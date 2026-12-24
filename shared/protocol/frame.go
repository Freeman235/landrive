package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// FrameMagic is ASCII "LD" (0x4C44).
	FrameMagic uint16 = 0x4C44
	// ProtocolVersion is the current binary frame version.
	ProtocolVersion uint8 = 0x01
	// FrameHeaderSize is 2 (Magic) + 1 (Version) + 1 (OpCode) + 4 (ReqID) + 4 (PayloadLen) = 12 bytes.
	FrameHeaderSize = 12
	// MaxPayloadSize is 4 MiB as specified in SPEC section 6.1.
	MaxPayloadSize uint32 = 4 * 1024 * 1024
	// MaxChunkSize is 1 MiB recommended streaming chunk size for READ/WRITE.
	MaxChunkSize uint32 = 1024 * 1024
)

// OpCode represents protocol operation codes defined in SPEC section 6.2.
type OpCode uint8

const (
	OpAuth          OpCode = 0x01
	OpHeartbeat     OpCode = 0x02
	OpStatFS        OpCode = 0x03
	OpGetAttr       OpCode = 0x10
	OpReadDir       OpCode = 0x11
	OpMkdirRmdir    OpCode = 0x12
	OpOpenCreate    OpCode = 0x20
	OpClose         OpCode = 0x21
	OpRead          OpCode = 0x22
	OpWrite         OpCode = 0x23
	OpFlush         OpCode = 0x24
	OpTruncate      OpCode = 0x25
	OpRename        OpCode = 0x26
	OpUnlink             OpCode = 0x27
	OpSetTimes           OpCode = 0x28
	OpSetDelete          OpCode = 0x29
	OpListLocks          OpCode = 0x30
	OpForceUnlock        OpCode = 0x31
	OpHandleRevoked      OpCode = 0xF0
	OpLockConflictNotify OpCode = 0xF1
)

var (
	ErrInvalidMagic      = errors.New("protocol: invalid frame magic")
	ErrUnsupportedVer    = errors.New("protocol: unsupported protocol version")
	ErrPayloadTooLarge   = errors.New("protocol: payload exceeds 4MB limit")
	ErrMalformedPayload  = errors.New("protocol: malformed binary payload")
)

// Frame is the length-prefixed big-endian binary protocol frame.
type Frame struct {
	Version uint8
	OpCode  OpCode
	ReqID   uint32
	Payload []byte
}

// WriteFrame writes a single binary frame to w in one write call to avoid splitting yamux/TLS records.
func WriteFrame(w io.Writer, op OpCode, reqID uint32, payload []byte) error {
	if uint32(len(payload)) > MaxPayloadSize {
		return fmt.Errorf("%w: %d bytes", ErrPayloadTooLarge, len(payload))
	}
	totalLen := FrameHeaderSize + len(payload)
	var stackBuf [4096]byte
	var buf []byte
	if totalLen <= len(stackBuf) {
		buf = stackBuf[:totalLen]
	} else {
		buf = make([]byte, totalLen)
	}
	binary.BigEndian.PutUint16(buf[0:2], FrameMagic)
	buf[2] = ProtocolVersion
	buf[3] = uint8(op)
	binary.BigEndian.PutUint32(buf[4:8], reqID)
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(payload)))
	if len(payload) > 0 {
		copy(buf[FrameHeaderSize:], payload)
	}
	_, err := w.Write(buf)
	return err
}

// ReadFrame reads a single binary frame from r.
func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	magic := binary.BigEndian.Uint16(hdr[0:2])
	if magic != FrameMagic {
		return nil, fmt.Errorf("%w: got 0x%04X", ErrInvalidMagic, magic)
	}
	ver := hdr[2]
	if ver != ProtocolVersion {
		return nil, fmt.Errorf("%w: got 0x%02X", ErrUnsupportedVer, ver)
	}
	op := OpCode(hdr[3])
	reqID := binary.BigEndian.Uint32(hdr[4:8])
	payloadLen := binary.BigEndian.Uint32(hdr[8:12])
	if payloadLen > MaxPayloadSize {
		return nil, fmt.Errorf("%w: %d bytes", ErrPayloadTooLarge, payloadLen)
	}

	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
	}
	return &Frame{
		Version: ver,
		OpCode:  op,
		ReqID:   reqID,
		Payload: payload,
	}, nil
}

// WriteJSONFrame serializes v as compact JSON and writes a frame.
func WriteJSONFrame(w io.Writer, op OpCode, reqID uint32, v interface{}) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, op, reqID, data)
}

// EncodeReadReq encodes a zero-copy binary READ request (20 bytes).
func EncodeReadReq(handleID uint64, offset int64, length uint32) []byte {
	var buf [20]byte
	binary.BigEndian.PutUint64(buf[0:8], handleID)
	binary.BigEndian.PutUint64(buf[8:16], uint64(offset))
	binary.BigEndian.PutUint32(buf[16:20], length)
	return buf[:]
}

// DecodeReadReq decodes a 20-byte binary READ request.
func DecodeReadReq(b []byte) (handleID uint64, offset int64, length uint32, err error) {
	if len(b) < 20 {
		return 0, 0, 0, ErrMalformedPayload
	}
	handleID = binary.BigEndian.Uint64(b[0:8])
	offset = int64(binary.BigEndian.Uint64(b[8:16]))
	length = binary.BigEndian.Uint32(b[16:20])
	return handleID, offset, length, nil
}

// EncodeReadResp encodes a binary READ response: 4-byte ErrCode + raw data (or UTF-8 error text).
func EncodeReadResp(code ErrCode, data []byte, errMsg string) []byte {
	if code != ErrOK {
		msgBytes := []byte(errMsg)
		buf := make([]byte, 4+len(msgBytes))
		binary.BigEndian.PutUint32(buf[0:4], uint32(code))
		copy(buf[4:], msgBytes)
		return buf
	}
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(buf[0:4], uint32(ErrOK))
	copy(buf[4:], data)
	return buf
}

// WriteReadOKFrame writes a zero-copy OpRead OK frame in-place.
// Caller must place the data payload in buf[FrameHeaderSize+4 : FrameHeaderSize+4+dataLen].
func WriteReadOKFrame(w io.Writer, reqID uint32, buf []byte, dataLen int) error {
	payloadLen := uint32(4 + dataLen)
	if payloadLen > MaxPayloadSize {
		return fmt.Errorf("%w: %d bytes", ErrPayloadTooLarge, payloadLen)
	}
	totalLen := FrameHeaderSize + 4 + dataLen
	if len(buf) < totalLen {
		return ErrMalformedPayload
	}
	binary.BigEndian.PutUint16(buf[0:2], FrameMagic)
	buf[2] = ProtocolVersion
	buf[3] = uint8(OpRead)
	binary.BigEndian.PutUint32(buf[4:8], reqID)
	binary.BigEndian.PutUint32(buf[8:12], payloadLen)
	binary.BigEndian.PutUint32(buf[12:16], uint32(ErrOK))
	_, err := w.Write(buf[:totalLen])
	return err
}

// DecodeReadResp decodes a binary READ response.
func DecodeReadResp(b []byte) (code ErrCode, data []byte, errMsg string, err error) {
	if len(b) < 4 {
		return ErrIO, nil, "", ErrMalformedPayload
	}
	code = ErrCode(binary.BigEndian.Uint32(b[0:4]))
	if code != ErrOK {
		return code, nil, string(b[4:]), nil
	}
	return ErrOK, b[4:], "", nil
}

// EncodeWriteReq encodes a binary WRITE request: HandleID (8B) + Offset (8B) + raw data.
func EncodeWriteReq(handleID uint64, offset int64, data []byte) []byte {
	buf := make([]byte, 16+len(data))
	binary.BigEndian.PutUint64(buf[0:8], handleID)
	binary.BigEndian.PutUint64(buf[8:16], uint64(offset))
	copy(buf[16:], data)
	return buf
}

// DecodeWriteReq decodes a binary WRITE request.
func DecodeWriteReq(b []byte) (handleID uint64, offset int64, data []byte, err error) {
	if len(b) < 16 {
		return 0, 0, nil, ErrMalformedPayload
	}
	handleID = binary.BigEndian.Uint64(b[0:8])
	offset = int64(binary.BigEndian.Uint64(b[8:16]))
	return handleID, offset, b[16:], nil
}

// EncodeWriteResp encodes a binary WRITE response: ErrCode (4B) + Written (4B) + optional error text.
func EncodeWriteResp(code ErrCode, written uint32, errMsg string) []byte {
	msgBytes := []byte(errMsg)
	buf := make([]byte, 8+len(msgBytes))
	binary.BigEndian.PutUint32(buf[0:4], uint32(code))
	binary.BigEndian.PutUint32(buf[4:8], written)
	copy(buf[8:], msgBytes)
	return buf
}

// DecodeWriteResp decodes a binary WRITE response.
func DecodeWriteResp(b []byte) (code ErrCode, written uint32, errMsg string, err error) {
	if len(b) < 8 {
		return ErrIO, 0, "", ErrMalformedPayload
	}
	code = ErrCode(binary.BigEndian.Uint32(b[0:4]))
	written = binary.BigEndian.Uint32(b[4:8])
	if len(b) > 8 {
		errMsg = string(b[8:])
	}
	return code, written, errMsg, nil
}
