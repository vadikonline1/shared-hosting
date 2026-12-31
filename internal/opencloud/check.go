package opencloud

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CheckS3 writes a small object in the bucket and deletes it. OpenCloud itself
// starts with wrong keys and only fails when somebody uploads a file.
func CheckS3(ctx context.Context, c S3Config) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	key := "hpanel-test-" + rand.Text()
	if err := s3Do(ctx, c, http.MethodPut, key, "hpanel"); err != nil {
		return fmt.Errorf("S3: %w", err)
	}
	if err := s3Do(ctx, c, http.MethodDelete, key, ""); err != nil {
		return fmt.Errorf("S3: scrierea merge, dar nu și ștergerea: %w", err)
	}
	return nil
}

var s3CodeRe = regexp.MustCompile(`<Code>([A-Za-z0-9]{1,60})</Code>`)

var s3Codes = map[string]string{
	"NoSuchBucket":          "bucketul nu există; creează-l întâi la furnizor",
	"InvalidAccessKeyId":    "cheia de acces nu e recunoscută",
	"SignatureDoesNotMatch": "cheia secretă e greșită",
	"AccessDenied":          "cheile nu au drept de scriere în bucket",
}

func s3Do(ctx context.Context, c S3Config, method, key, body string) error {
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+"/"+c.Bucket+"/"+key, strings.NewReader(body))
	if err != nil {
		return err
	}
	sign(req, c, body, time.Now().UTC())
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s nu răspunde: %w", c.Endpoint, errors.Unwrap(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 300 {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	code := ""
	if m := s3CodeRe.FindSubmatch(b); m != nil {
		code = string(m[1])
	}
	if msg := s3Codes[code]; msg != "" {
		return errors.New(msg)
	}
	return fmt.Errorf("serverul a răspuns %s", strings.TrimSpace(resp.Status+" "+code))
}

// sign adds an AWS Signature Version 4.
func sign(req *http.Request, c S3Config, body string, now time.Time) {
	date, stamp := now.Format("20060102"), now.Format("20060102T150405Z")
	sum := sha256.Sum256([]byte(body))
	hash := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", hash)
	const signed = "host;x-amz-content-sha256;x-amz-date"
	canon := strings.Join([]string{req.Method, req.URL.EscapedPath(), "",
		"host:" + req.URL.Host, "x-amz-content-sha256:" + hash, "x-amz-date:" + stamp, "", signed, hash}, "\n")
	scope := date + "/" + c.Region + "/s3/aws4_request"
	csum := sha256.Sum256([]byte(canon))
	mac := func(k []byte, s string) []byte {
		h := hmac.New(sha256.New, k)
		h.Write([]byte(s))
		return h.Sum(nil)
	}
	k := mac(mac(mac(mac([]byte("AWS4"+c.SecretKey), date), c.Region), "s3"), "aws4_request")
	sig := hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hex.EncodeToString(csum[:])))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

// CheckSMTP connects and logs in, without sending anything.
func CheckSMTP(ctx context.Context, c SMTPConfig) error {
	if err := checkSMTP(ctx, c); err != nil {
		return fmt.Errorf("SMTP %s:%d: %w", c.Host, c.Port, err)
	}
	return nil
}

func checkSMTP(ctx context.Context, c SMTPConfig) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if err != nil {
		return fmt.Errorf("nu răspunde: %w", err)
	}
	defer conn.Close()
	if t, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(t)
	}
	conf := &tls.Config{ServerName: c.Host, InsecureSkipVerify: c.Insecure}
	if c.Encryption == "ssltls" {
		conn = tls.Client(conn, conf)
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return err
	}
	defer cl.Close()
	if c.Encryption == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("serverul nu oferă STARTTLS pe acest port")
		}
		if err := cl.StartTLS(conf); err != nil {
			return err
		}
	}
	if c.User != "" {
		ok, mech := cl.Extension("AUTH")
		if !ok {
			return errors.New("serverul nu cere autentificare pe acest port")
		}
		var a smtp.Auth = plainAuth{c.User, c.Password}
		if !strings.Contains(" "+mech+" ", " PLAIN ") {
			a = loginAuth{c.User, c.Password}
		}
		if err := cl.Auth(a); err != nil {
			return fmt.Errorf("autentificarea a fost refuzată: %w", err)
		}
	}
	return cl.Quit()
}

// plainAuth and loginAuth, unlike net/smtp's, also work without encryption:
// that is the administrator's choice in the form.
type plainAuth struct{ user, pass string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a plainAuth) Next([]byte, bool) ([]byte, error) { return nil, nil }

type loginAuth struct{ user, pass string }

func (a loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }

func (a loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if strings.HasPrefix(strings.ToLower(string(from)), "user") {
		return []byte(a.user), nil
	}
	return []byte(a.pass), nil
}
