package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
)

var invalidProxyRequest = errors.New("invalid local proxy request")

func readSOCKS(socket *net.TCPConn) (string, error) {
	var buf [257]byte
	if _, err := io.ReadFull(socket, buf[:2]); err != nil || buf[0] != 5 || buf[1] == 0 {
		return "", invalidProxyRequest
	}
	methods := buf[:int(buf[1])]
	if _, err := io.ReadFull(socket, methods); err != nil {
		return "", err
	}
	if bytes.IndexByte(methods, 0) < 0 {
		_, _ = socket.Write([]byte{5, 0xff})
		return "", invalidProxyRequest
	}
	if _, err := socket.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	if _, err := io.ReadFull(socket, buf[:4]); err != nil {
		return "", err
	}
	switch {
	case buf[0] != 5 || buf[2] != 0:
		return rejectSOCKS(socket, 1)
	case buf[1] != 1:
		return rejectSOCKS(socket, 7)
	}
	var size int
	addressType := buf[3]
	switch addressType {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		if _, err := io.ReadFull(socket, buf[:1]); err != nil || buf[0] == 0 {
			return rejectSOCKS(socket, 8)
		}
		size = int(buf[0])
	default:
		return rejectSOCKS(socket, 8)
	}
	if _, err := io.ReadFull(socket, buf[:size+2]); err != nil {
		return "", err
	}
	var host string
	if addressType == 3 {
		host = string(buf[:size])
	} else {
		ip, _ := netip.AddrFromSlice(buf[:size])
		host = ip.String()
	}
	target := tcpTarget(net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(buf[size:size+2])))))
	if target == "" {
		return rejectSOCKS(socket, 8)
	}
	return target, nil
}

func rejectSOCKS(socket *net.TCPConn, code byte) (string, error) {
	_ = socksReply(socket, code)
	return "", invalidProxyRequest
}

func socksReply(socket *net.TCPConn, code byte) error {
	_, err := socket.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func writeSOCKSResult(socket *net.TCPConn, status int) error {
	switch status {
	case http.StatusOK:
		return socksReply(socket, 0)
	case http.StatusForbidden:
		return socksReply(socket, 2)
	case http.StatusGatewayTimeout:
		return socksReply(socket, 6)
	default:
		return socksReply(socket, 1)
	}
}

type bufferedTCP struct {
	*net.TCPConn
	reader *bufio.Reader
}

func (s bufferedTCP) Read(dst []byte) (int, error) { return s.reader.Read(dst) }

func readCONNECT(socket *net.TCPConn) (net.Conn, string, error) {
	const headerLimit = 8 << 10
	reader := bufio.NewReaderSize(socket, headerLimit)
	var raw bytes.Buffer
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil || raw.Len()+len(line) > headerLimit {
			_ = writeCONNECTResult(socket, http.StatusRequestHeaderFieldsTooLarge)
			return nil, "", invalidProxyRequest
		}
		raw.Write(line)
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	req, err := http.ReadRequest(bufio.NewReader(&raw))
	if err != nil {
		_ = writeCONNECTResult(socket, http.StatusBadRequest)
		return nil, "", invalidProxyRequest
	}
	if req.Method != http.MethodConnect {
		_ = writeCONNECTResult(socket, http.StatusMethodNotAllowed)
		return nil, "", invalidProxyRequest
	}
	target := tcpTarget(req.RequestURI)
	if target == "" || req.ContentLength != 0 || len(req.TransferEncoding) > 0 {
		_ = writeCONNECTResult(socket, http.StatusBadRequest)
		return nil, "", invalidProxyRequest
	}
	return bufferedTCP{socket, reader}, target, nil
}

func writeCONNECTResult(socket *net.TCPConn, status int) error {
	if status == http.StatusOK {
		_, err := io.WriteString(socket, "HTTP/1.1 200 Connection Established\r\n\r\n")
		return err
	}
	switch status {
	case 400, 403, 405, 429, 431, 502, 504:
	default:
		status = http.StatusBadGateway
	}
	allow := ""
	if status == http.StatusMethodNotAllowed {
		allow = "Allow: CONNECT\r\n"
	}
	_, err := fmt.Fprintf(socket, "HTTP/1.1 %d %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", status, http.StatusText(status), allow)
	return err
}
