package torlaunch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	maxControlLine  = 16 << 10
	maxReplyLines   = 1000
	controlDeadline = 30 * time.Second
)

// control is a minimal Tor control-protocol client (control-spec.txt):
// one command at a time, bounded line length and reply size.
type control struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialControl(ctx context.Context, addr string) (*control, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connecting to Tor's control port: %w", err)
	}
	return &control{conn: conn, r: bufio.NewReaderSize(conn, maxControlLine)}, nil
}

func (c *control) Close() error { return c.conn.Close() }

func (c *control) readLine() (string, error) {
	b, err := c.r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errors.New("tor control: reply line too long")
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// do sends one command and returns the text of each reply line.
func (c *control) do(cmd string) ([]string, error) {
	if strings.ContainsAny(cmd, "\r\n") {
		return nil, errors.New("tor control: refusing command with a line break")
	}
	_ = c.conn.SetDeadline(time.Now().Add(controlDeadline))
	if _, err := c.conn.Write([]byte(cmd + "\r\n")); err != nil {
		return nil, err
	}
	var lines []string
	for len(lines) < maxReplyLines {
		line, err := c.readLine()
		if err != nil {
			return nil, err
		}
		if len(line) < 4 {
			return nil, fmt.Errorf("tor control: malformed reply %q", line)
		}
		code, sep, text := line[:3], line[3], line[4:]
		if _, err := strconv.Atoi(code); err != nil {
			return nil, fmt.Errorf("tor control: malformed reply %q", truncate(line, 60))
		}
		if sep == '+' { // data block, ends with a line holding a single "."
			var data []string
			for {
				d, err := c.readLine()
				if err != nil {
					return nil, err
				}
				if d == "." {
					break
				}
				if len(data) >= maxReplyLines {
					return nil, errors.New("tor control: reply too long")
				}
				data = append(data, strings.TrimPrefix(d, "."))
			}
			text += strings.Join(data, "\n")
		}
		if code[0] != '2' {
			if sep == ' ' {
				return nil, fmt.Errorf("tor control: %s %q", code, truncate(text, 120))
			}
			continue
		}
		lines = append(lines, text)
		if sep == ' ' {
			return lines, nil
		}
	}
	return nil, errors.New("tor control: reply too long")
}

func (c *control) getInfo(key string) (string, error) {
	lines, err := c.do("GETINFO " + key)
	if err != nil {
		return "", err
	}
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return v, nil
		}
	}
	return "", fmt.Errorf("tor control: no value for %s", key)
}

// parseBootstrap reads "NOTICE BOOTSTRAP PROGRESS=45 TAG=x SUMMARY="..."".
func parseBootstrap(v string) (pct int, summary string) {
	if _, rest, ok := strings.Cut(v, "PROGRESS="); ok {
		end := 0
		for end < len(rest) && end < 3 && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		pct, _ = strconv.Atoi(rest[:end])
	}
	if _, rest, ok := strings.Cut(v, `SUMMARY="`); ok {
		summary, _, _ = strings.Cut(rest, `"`)
	}
	return min(pct, 100), clean(summary)
}

// clean strips control characters from text that came from another
// process before it is printed.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, truncate(s, 200))
}

// parseListener takes the first address from a GETINFO net/listeners/*
// value (a list of quoted strings) and requires a loopback IPv4 address.
func parseListener(v string) (string, error) {
	first, _, _ := strings.Cut(strings.TrimSpace(v), " ")
	addr, err := strconv.Unquote(first)
	if err != nil {
		addr = first
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("tor reported an unusable address %q", truncate(addr, 60))
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("tor listener %q is not on loopback", truncate(addr, 60))
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return "", fmt.Errorf("tor reported a bad port %q", port)
	}
	return addr, nil
}
