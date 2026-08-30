package main

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/eclipse/paho.golang/paho"
	"github.com/nvx/go-rfid"
	"github.com/nvx/go-rfid/pm3"
	"github.com/nvx/go-subspace-relay"
	"github.com/nvx/go-subspace-relay-logger"
	subspacerelaypb "github.com/nvx/subspace-relay"
	"go.bug.st/serial"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// This can be set at build time using the following go build command:
// go build -ldflags="-X 'main.defaultBrokerURL=mqtts://user:pass@example.com:1234'"
var defaultBrokerURL string

func main() {
	ctx := context.Background()
	var (
		portName     = flag.String("port", os.Getenv("PORT"), "proxmark3 serial port")
		brokerFlag   = flag.String("broker-url", "", "MQTT Broker URL")
		discovery    = flag.Bool("discovery.plaintext", false, "Enable plaintext discovery")
		pubKeyString = flag.String("discovery.secure", "", "Enable secure discovery by the provided ECDH key only (hex bytes)")
		printVersion = flag.Bool("version", false, "Print the version and exit")
	)
	flag.Parse()

	if *printVersion {
		srlog.PrintVersion()
		return
	}

	srlog.InitLogger()

	brokerURL := cmp.Or(*brokerFlag, os.Getenv("BROKER_URL"), defaultBrokerURL)
	if brokerURL == "" {
		slog.ErrorContext(ctx, "No broker URI specified, either specify as a flag or set the BROKER_URI environment variable")
		flag.Usage()
		os.Exit(2)
	}

	if *portName == "" {
		slog.ErrorContext(ctx, "No port specified, either specify as a flag or set the PORT environment variable")
		flag.Usage()
		os.Exit(2)
	}

	var pubKey *ecdh.PublicKey
	if *pubKeyString != "" {
		var err error
		var b []byte

		b, err = hex.DecodeString(*pubKeyString)
		if err != nil {
			slog.ErrorContext(ctx, "Error decoding public key", rfid.ErrorAttrs(err))
			flag.Usage()
			os.Exit(2)
		}

		pubKey, err = ecdh.X25519().NewPublicKey(b)
		if err != nil {
			slog.ErrorContext(ctx, "Error parsing public key", rfid.ErrorAttrs(err))
			flag.Usage()
			os.Exit(2)
		}
	}

	port, err := serial.Open(*portName, &serial.Mode{
		BaudRate: 115200,
	})
	if err != nil {
		slog.ErrorContext(ctx, "Error opening serial port", rfid.ErrorAttrs(err))
		os.Exit(1)
	}
	defer port.Close()

	err = port.SetReadTimeout(100 * time.Millisecond)
	if err != nil {
		slog.ErrorContext(ctx, "Error setting read timeout", rfid.ErrorAttrs(err))
		os.Exit(1)
	}

	h := &handler{
		plaintextDiscovery: *discovery,
		pubKey:             pubKey,
		pm3:                pm3.New(port),
		fsc:                32,
		relayInfo: &subspacerelaypb.RelayInfo{
			SupportedPayloadTypes: []subspacerelaypb.PayloadType{subspacerelaypb.PayloadType_PAYLOAD_TYPE_PCSC_READER},
			ConnectionType:        subspacerelaypb.ConnectionType_CONNECTION_TYPE_NFC,
			Protocol:              subspacerelaypb.Protocol_PROTOCOL_14443A_4,
			UserAgent:             srlog.UserAgent(),
		},
		interruptChannel: make(chan os.Signal, 10),
	}
	h.pm3.DebugPrintStringHandler = h.debugPrintStringHandler

	err = h.run(ctx, brokerURL)
	if err != nil {
		slog.ErrorContext(ctx, "Error", rfid.ErrorAttrs(err))
		os.Exit(1)
	}
}

type handler struct {
	plaintextDiscovery bool
	pubKey             *ecdh.PublicKey
	relayInfo          *subspacerelaypb.RelayInfo
	discovery          *subspacerelaypb.RelayDiscovery
	pm3                *pm3.PM3
	fsc                int
	interruptChannel   chan os.Signal
}

func (h *handler) run(ctx context.Context, brokerURL string) (err error) {
	defer rfid.DeferWrap(ctx, &err)

	defer h.pm3.SendCommand(ctx, pm3.CommandDropField)

	err = h.connectCard(ctx)
	if err != nil {
		err = fmt.Errorf("error communicating with card: %w", err)
		return
	}

	m, err := subspacerelay.New(ctx, brokerURL, "")
	if err != nil {
		err = fmt.Errorf("error connecting to broker: %w", err)
		return
	}

	h.discovery = &subspacerelaypb.RelayDiscovery{
		RelayId:   m.RelayID,
		RelayInfo: h.relayInfo,
	}

	m.RegisterHandler(h)

	slog.InfoContext(ctx, "Connected, provide the relay_id to your friendly neighbourhood RFID hacker", slog.String("relay_id", m.RelayID))

	if h.plaintextDiscovery || h.pubKey != nil {
		slog.DebugContext(ctx, "Sending discovery")
		err = m.SendDiscoveryResponse(ctx, nil, h.discovery, h.pubKey)
		if err != nil {
			err = fmt.Errorf("error sending discovery response: %w", err)
			return
		}
	}

	signal.Notify(h.interruptChannel, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(h.interruptChannel)

	<-h.interruptChannel
	err = m.SendUnsolicited(ctx, &subspacerelaypb.Message{Message: &subspacerelaypb.Message_Disconnect{Disconnect: &subspacerelaypb.Disconnect{}}})
	if err != nil {
		slog.ErrorContext(ctx, "Error sending disconnect message", rfid.ErrorAttrs(err))
	}

	return m.Close()
}

func (h *handler) HandleMQTT(ctx context.Context, r *subspacerelay.SubspaceRelay, p *paho.Publish) bool {
	req, err := r.Parse(ctx, p)
	if err != nil {
		slog.ErrorContext(ctx, "Error parsing request message", rfid.ErrorAttrs(err))
		return false
	}

	switch msg := req.Message.(type) {
	case *subspacerelaypb.Message_Payload:
		err = r.HandlePayload(ctx, p.Properties, msg.Payload, h.handlePayload, h.relayInfo.SupportedPayloadTypes...)
	case *subspacerelaypb.Message_RequestRelayInfo:
		err = r.SendReply(ctx, p.Properties, &subspacerelaypb.Message{Message: &subspacerelaypb.Message_RelayInfo{
			RelayInfo: h.relayInfo,
		}})
	case *subspacerelaypb.Message_Log:
		slog.InfoContext(ctx, "Log from controller: "+msg.Log.Message)
	case *subspacerelaypb.Message_RequestRelayDiscovery:
		slog.DebugContext(ctx, "Discovery request")
		err = r.HandleDiscoveryRequest(ctx, p.Properties, h.discovery, h.plaintextDiscovery, h.pubKey, msg.RequestRelayDiscovery)
	case *subspacerelaypb.Message_Disconnect:
		if msg.Disconnect.Temporary {
			// TODO: Reselect card here perhaps?
			slog.InfoContext(ctx, "Controller initiated temporary disconnect")
			return true
		}
		slog.InfoContext(ctx, "Controller initiated shutdown")
		select {
		case h.interruptChannel <- syscall.SIGINT:
		default:
		}
	default:
		err = errors.New("unsupported message")
	}
	if err != nil {
		slog.ErrorContext(ctx, "Error handling request", rfid.ErrorAttrs(err))

		err = r.SendLog(ctx, &subspacerelaypb.Log{Message: "Error handling request: " + err.Error()})
		if err != nil {
			slog.ErrorContext(ctx, "Error sending error log", rfid.ErrorAttrs(err))
		}

		return false
	}
	return true
}

func (h *handler) handlePayload(ctx context.Context, payload *subspacerelaypb.Payload) (_ []byte, err error) {
	defer rfid.DeferWrap(ctx, &err)

	capdu := payload.Payload

	var fullData []byte
	moreData := true
	for moreData {
		for {
			flags := pm3.ISO14443AReaderFlagClearTrace | pm3.ISO14443AReaderFlagAPDU | pm3.ISO14443AReaderFlagNoDisconnect
			n := min(h.fsc, len(capdu))
			if n != len(capdu) {
				flags |= pm3.ISO14443AReaderFlagSendChaining
			}
			err = h.pm3.CommandHFISO14443AReader(ctx, flags, 0, 0, 0, capdu[:n])
			if err != nil {
				return
			}
			capdu = capdu[n:]
			if len(capdu) == 0 {
				break
			}

			// read response to chaining before we loop
			var res pm3.Response
			res, err = h.pm3.ReadResponse(ctx)
			if err != nil {
				return
			}
			if res.Command != pm3.CommandACK {
				err = fmt.Errorf("unexpected response: %04X", res.Command)
				return
			}
		}
		capdu = nil

		var res pm3.Response
		res, err = h.pm3.ReadResponse(ctx)
		if err != nil {
			return
		}
		if res.Command != pm3.CommandACK {
			err = fmt.Errorf("unexpected response: %04X", res.Command)
			return
		}

		var arg0, arg1 uint64
		var data []byte
		arg0, arg1, _, data, err = res.Mix()
		if err != nil {
			return
		}

		if int64(arg0) <= 0 || arg0 > uint64(len(data)) {
			err = fmt.Errorf("error exchanging APDU: %d", int(arg0))
			return
		}

		data = data[:int(arg0)]

		// for some reason the proxmark3 leaves the crc16 here
		if len(data) < 2 {
			err = fmt.Errorf("response too short - missing crc")
			return
		}
		data = data[:len(data)-2]

		if fullData == nil {
			fullData = data
		} else {
			fullData = append(fullData, data...)
		}

		moreData = arg1&0x10 != 0
	}

	return fullData, nil
}

func (h *handler) debugPrintStringHandler(ctx context.Context, debugPrintString pm3.DebugPrintString) {
	slog.InfoContext(ctx, "Proxmark: "+debugPrintString.Data)
}

func (h *handler) connectCard(ctx context.Context) (err error) {
	defer rfid.DeferWrap(ctx, &err)

	// ensure we start with a clean slate
	err = h.pm3.SendCommand(ctx, pm3.CommandDropField)
	if err != nil {
		return
	}
	time.Sleep(100 * time.Millisecond)

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	slog.InfoContext(ctx, "Connecting to card")

	flags := pm3.ISO14443AReaderFlagClearTrace | pm3.ISO14443AReaderFlagConnect | pm3.ISO14443AReaderFlagNoDisconnect
	err = h.pm3.CommandHFISO14443AReader(ctx, flags, 0, 0, 0, nil)
	if err != nil {
		return
	}

	res, err := h.pm3.ReadResponse(ctx)
	if err != nil {
		return
	}
	if res.Command != pm3.CommandACK {
		err = fmt.Errorf("unexpected response: %04X", res.Command)
		return
	}

	arg0, _, _, data, err := res.Mix()
	if err != nil {
		return
	}

	if arg0 == 0 {
		err = errors.New("card not found")
		return
	}

	var cardSelect pm3.ISO14443ACardSelect
	err = cardSelect.UnmarshalBinary(data)
	if err != nil {
		return
	}

	slog.InfoContext(ctx, "Got card", rfid.LogHex("uid", cardSelect.UID), rfid.LogHex("ats", cardSelect.ATS))

	h.relayInfo.Uid = cardSelect.UID
	h.relayInfo.Sak = []byte{cardSelect.SAK}
	h.relayInfo.Atqa = cardSelect.ATQA
	h.relayInfo.Ats = cardSelect.ATS

	if len(h.relayInfo.Ats) != 0 {
		var ats rfid.ATS
		err = ats.UnmarshalBinary(h.relayInfo.Ats)
		if err != nil {
			return
		}

		h.fsc = ats.FSC()
	}

	return nil
}
