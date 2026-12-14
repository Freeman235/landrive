package protocol

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := EncodeReadReq(42, 1048576, 262144)
	if err := WriteFrame(&buf, OpRead, 99, payload); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	f, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if f.OpCode != OpRead || f.ReqID != 99 {
		t.Fatalf("unexpected header: op=%v reqID=%d", f.OpCode, f.ReqID)
	}
	hid, off, length, err := DecodeReadReq(f.Payload)
	if err != nil {
		t.Fatalf("DecodeReadReq failed: %v", err)
	}
	if hid != 42 || off != 1048576 || length != 262144 {
		t.Fatalf("unexpected decoded values: hid=%d off=%d len=%d", hid, off, length)
	}
}

func TestWriteCodecRoundTrip(t *testing.T) {
	data := []byte("hello-landrive-ntfs-passthrough")
	req := EncodeWriteReq(7, 8192, data)
	hid, off, got, err := DecodeWriteReq(req)
	if err != nil {
		t.Fatalf("DecodeWriteReq: %v", err)
	}
	if hid != 7 || off != 8192 || !bytes.Equal(got, data) {
		t.Fatalf("mismatch hid=%d off=%d got=%q", hid, off, string(got))
	}

	resp := EncodeWriteResp(ErrSharingViolation, 0, "file locked by wps.exe")
	code, written, msg, err := DecodeWriteResp(resp)
	if err != nil {
		t.Fatalf("DecodeWriteResp: %v", err)
	}
	if code != ErrSharingViolation || written != 0 || msg != "file locked by wps.exe" {
		t.Fatalf("mismatch code=%v written=%d msg=%q", code, written, msg)
	}
}
