package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNoImage: the image must be pulled first.
var ErrNoImage = errors.New("imaginea nu e descărcată")

// Answer is typed when a program run with a TTY has printed Ask.
type Answer struct{ Ask, Reply string }

// RunOnce runs a container to its end and removes it. It returns the end of
// what the program printed; a program that fails is an error.
func (c *Client) RunOnce(ctx context.Context, s Spec, answers ...Answer) (string, error) {
	s.Once, s.TTY = true, len(answers) > 0
	if err := c.Remove(ctx, s.Name); err != nil { // left by an interrupted run
		return "", err
	}
	if _, err := c.Create(ctx, s); err != nil {
		return "", err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = c.Remove(ctx, s.Name)
	}()
	path := "/containers/" + url.PathEscape(s.Name)
	var talk chan error
	if s.TTY {
		conn, err := c.attach(ctx, path)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		talk = make(chan error, 1)
		go func() { talk <- converse(conn, answers) }()
	}
	if err := c.Start(ctx, s.Name); err != nil {
		return "", err
	}
	resp, err := c.do(ctx, http.MethodPost, path+"/wait", nil, nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var end struct{ StatusCode int }
	if err := json.NewDecoder(resp.Body).Decode(&end); err != nil {
		return "", err
	}
	out, err := c.Logs(ctx, s.Name, 100)
	if err != nil {
		return "", err
	}
	if talk != nil {
		select {
		case err := <-talk:
			if err != nil {
				return out, err
			}
		case <-time.After(5 * time.Second):
			return out, errors.New("programul nu a cerut ce era de așteptat")
		}
	}
	if end.StatusCode != 0 {
		return out, fmt.Errorf("comanda a eșuat (cod %d)", end.StatusCode)
	}
	return out, nil
}

// attach opens the terminal of a container.
func (c *Client) attach(ctx context.Context, path string) (io.ReadWriteCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path+"/attach?stream=1&stdin=1&stdout=1&stderr=1", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "tcp")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker: %w", err)
	}
	conn, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
		resp.Body.Close()
		return nil, fmt.Errorf("docker: attach: %s", resp.Status)
	}
	return conn, nil
}

// converse waits for each question before it types the answer: typed sooner,
// a password would be echoed and stay in the container's log.
func converse(conn io.ReadWriter, answers []Answer) error {
	var seen strings.Builder
	buf := make([]byte, 1024)
	for _, a := range answers {
		for !strings.Contains(seen.String(), a.Ask) {
			n, err := conn.Read(buf)
			seen.Write(buf[:n])
			if err != nil {
				return errors.New("programul s-a oprit înainte să ceară parola")
			}
		}
		_, rest, _ := strings.Cut(seen.String(), a.Ask)
		seen.Reset()
		seen.WriteString(rest)
		time.Sleep(500 * time.Millisecond) // it turns the echo off after asking
		if _, err := io.WriteString(conn, a.Reply+"\n"); err != nil {
			return err
		}
	}
	go func() { _, _ = io.Copy(io.Discard, conn) }()
	return nil
}
