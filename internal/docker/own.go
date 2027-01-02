package docker

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// Own hands directories of the server that a container mounts to the user its
// program runs as, as Docker does with a new volume: the owner comes from the
// image, else it is the user of the container. dirs are the sources of the
// mounts, made by Docker, each with the directory whose files go in it ("" =
// none). The container is created and has not started. It returns the
// directories that are done.
func (c *Client) Own(ctx context.Context, name string, dirs map[string]string) (given []string, err error) {
	var ct struct {
		Image  string
		Config struct{ User string }
		Mounts []struct {
			Source, Destination string
			RW                  bool
		}
	}
	if err := c.getJSON(ctx, "/containers/"+url.PathEscape(name)+"/json", &ct); err != nil {
		return given, err
	}
	image := "" // a container of the image alone, without the mounts
	defer func() {
		if image != "" {
			_ = c.simple(context.WithoutCancel(ctx), http.MethodDelete, "/containers/"+image, url.Values{"force": {"1"}, "v": {"1"}})
		}
	}()
	for _, m := range ct.Mounts {
		from, ok := dirs[m.Source]
		if !ok || !m.RW || path.Dir(m.Destination) == m.Destination {
			continue
		}
		if image == "" {
			id, err := c.Create(ctx, Spec{Name: name + "-own", Image: ct.Image, Once: true})
			if err != nil {
				return given, err
			}
			image = id
		}
		uid, gid, err := c.owner(ctx, image, m.Destination, ct.Config.User)
		if err != nil {
			return given, err
		}
		pr, pw := io.Pipe()
		go func() { pw.CloseWithError(tarOwned(pw, from, path.Base(m.Destination), uid, gid)) }()
		resp, err := c.doRaw(ctx, http.MethodPut, "/containers/"+url.PathEscape(name)+"/archive",
			url.Values{"path": {path.Dir(m.Destination)}}, "application/x-tar", pr)
		pr.Close()
		if err != nil {
			return given, err
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			return given, fmt.Errorf("docker: %s: %s", m.Destination, strings.TrimSpace(string(b)))
		}
		given = append(given, m.Source)
	}
	return given, nil
}

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	resp, err := c.do(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

// owner is who owns dir in a container, or, when it is root's or missing,
// the user (name or number, maybe with :group) that the container runs as.
func (c *Client) owner(ctx context.Context, id, dir, as string) (uid, gid int, err error) {
	err = c.fromContainer(ctx, id, dir, func(h *tar.Header, _ io.Reader) { uid, gid = h.Uid, h.Gid })
	if err != nil && !errors.Is(err, ErrNoSuchContainer) { // also "no such path"
		return 0, 0, err
	}
	u, g, _ := strings.Cut(as, ":")
	if uid != 0 || u == "" || u == "root" || u == "0" {
		return uid, gid, nil
	}
	if uid, err = strconv.Atoi(u); err == nil {
		gid = uid
	}
	named := err != nil
	_ = c.fromContainer(ctx, id, "/etc/passwd", func(_ *tar.Header, r io.Reader) {
		for s := bufio.NewScanner(r); s.Scan(); {
			if f := strings.Split(s.Text(), ":"); len(f) > 3 && (f[0] == u || f[2] == u) {
				uid, _ = strconv.Atoi(f[2])
				gid, _ = strconv.Atoi(f[3])
				named = false
				return
			}
		}
	})
	if named {
		return 0, 0, nil
	}
	if n, err := strconv.Atoi(g); err == nil {
		gid = n
	}
	return uid, gid, nil
}

// fromContainer reads the first entry of a path in a container.
func (c *Client) fromContainer(ctx context.Context, id, p string, use func(*tar.Header, io.Reader)) error {
	ctx, cancel := context.WithCancel(ctx) // the rest is not read
	defer cancel()
	resp, err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/archive", url.Values{"path": {p}}, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	tr := tar.NewReader(resp.Body)
	h, err := tr.Next()
	if err != nil {
		return err
	}
	use(h, tr)
	return nil
}

// tarOwned archives from (files and directories) as name, owned by uid. The
// directory stays open to the other programs of the project; on the server
// the site's own folder keeps everyone else out.
func tarOwned(w io.Writer, from, name string, uid, gid int) error {
	tw := tar.NewWriter(w)
	top := &tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o777, Uid: uid, Gid: gid}
	if err := tw.WriteHeader(top); err != nil {
		return err
	}
	if from == "" {
		return tw.Close()
	}
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == from || !(d.IsDir() || d.Type().IsRegular()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		h, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		h.Name = path.Join(name, filepath.ToSlash(rel))
		h.Uname, h.Gname, h.Uid, h.Gid = "", "", uid, gid
		h.Mode = int64(openMode(p, info).Perm())
		if d.IsDir() {
			h.Name += "/"
			return tw.WriteHeader(h)
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err = io.CopyN(tw, f, h.Size)
		return err
	})
	if err != nil {
		return err
	}
	return tw.Close()
}
