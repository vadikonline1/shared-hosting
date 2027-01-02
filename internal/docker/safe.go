package docker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// The docker compose command runs as the panel: every path in a compose file
// that it reads itself (build contexts, env_file, secrets) must stay in the
// site, or a project could read the panel's own files.

// bannedKeys are the service settings that leave the container, reach the
// containers of other sites, or make compose run or read something else.
var bannedKeys = []string{
	"provider", "extends", "volumes_from", "external_links", "label_file", "credential_spec", "use_api_socket",
	"post_start", "pre_stop", "cgroup", "cgroup_parent", "device_cgroup_rules", "gpus", "runtime", "uts", "models",
}

type checker struct {
	dir   string   // the project
	roots []string // where its paths may lead, links followed
}

// checkCompose refuses what bannedKeys and the paths above describe.
func checkCompose(b []byte, dir string, roots []string) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	// compose would merge a second document over the one checked here.
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("fișierul compose trebuie să aibă un singur document YAML")
	}
	c := checker{dir: dir}
	for _, r := range append([]string{dir}, roots...) {
		real, err := filepath.EvalSymlinks(r)
		if err != nil {
			return err
		}
		c.roots = append(c.roots, real)
	}
	for _, k := range []string{"include", "extends", "models"} {
		if doc[k] != nil {
			return fmt.Errorf("%s nu e permis în compose", k)
		}
	}
	for _, kind := range []string{"volumes", "networks", "secrets", "configs"} {
		for name, v := range asMap(doc[kind]) {
			x := asMap(v)
			if e := x["external"]; e != nil && e != false {
				return fmt.Errorf("%s %s: external nu e permis", kind, name)
			}
			if x["driver_opts"] != nil {
				return fmt.Errorf("%s %s: driver_opts nu e permis", kind, name)
			}
			if f := x["file"]; f != nil {
				if err := c.path(f); err != nil {
					return fmt.Errorf("%s %s: %w", kind, name, err)
				}
			}
		}
	}
	for name, v := range asMap(doc["services"]) {
		if err := c.service(asMap(v)); err != nil {
			return fmt.Errorf("serviciul %s: %w", name, err)
		}
	}
	return nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		return x
	}
	return []any{v}
}

func (c *checker) service(s map[string]any) error {
	for _, k := range bannedKeys {
		if s[k] != nil {
			return fmt.Errorf("%s nu e permis", k)
		}
	}
	for _, o := range asList(s["security_opt"]) {
		if t := fmt.Sprint(o); !strings.HasPrefix(t, "no-new-privileges") {
			return fmt.Errorf("security_opt %s nu e permis", t)
		}
	}
	for _, f := range asList(s["env_file"]) {
		if m := asMap(f); m != nil {
			f = m["path"]
		}
		if err := c.path(f); err != nil {
			return fmt.Errorf("env_file: %w", err)
		}
	}
	for _, v := range asList(s["volumes"]) {
		src := ""
		switch x := v.(type) {
		case string:
			if a, _, ok := strings.Cut(x, ":"); ok && strings.HasPrefix(a, ".") {
				src = a
			}
		case map[string]any:
			if t := fmt.Sprint(x["type"]); strings.Contains(t, "$") || t == "npipe" || t == "cluster" {
				return fmt.Errorf("volum de tipul %s nu e permis", t)
			} else if t == "bind" {
				src = fmt.Sprint(x["source"])
			}
		}
		if src != "" {
			if err := c.path(src); err != nil {
				return fmt.Errorf("volumes: %w", err)
			}
		}
	}
	if b, ok := s["build"].(string); ok {
		return c.context(b)
	}
	b := asMap(s["build"])
	for _, k := range []string{"ssh", "privileged", "entitlements", "isolation"} {
		if b[k] != nil {
			return fmt.Errorf("build.%s nu e permis", k)
		}
	}
	if n := b["network"]; n != nil && n != "none" && n != "default" {
		return fmt.Errorf("build.network %v nu e permis", n)
	}
	for _, k := range []string{"cache_from", "cache_to"} {
		for _, v := range asList(b[k]) {
			if t := fmt.Sprint(v); strings.ContainsAny(t, "$") || strings.Contains(t, "type=") && !strings.Contains(t, "type=registry") && !strings.Contains(t, "type=inline") {
				return fmt.Errorf("build.%s %s nu e permis", k, t)
			}
		}
	}
	if b == nil {
		return nil
	}
	ctx := "."
	if b["context"] != nil {
		ctx = fmt.Sprint(b["context"])
	}
	if err := c.context(ctx); err != nil {
		return err
	}
	if f := b["dockerfile"]; f != nil && !strings.Contains(ctx, "://") {
		if err := c.path(filepath.Join(ctx, clean(f))); err != nil {
			return fmt.Errorf("build.dockerfile: %w", err)
		}
	}
	switch x := b["additional_contexts"].(type) {
	case map[string]any:
		for _, v := range x {
			if err := c.context(fmt.Sprint(v)); err != nil {
				return err
			}
		}
	case []any:
		for _, v := range x {
			_, to, _ := strings.Cut(fmt.Sprint(v), "=")
			if err := c.context(to); err != nil {
				return err
			}
		}
	}
	return nil
}

// clean keeps what filepath.Join would hide from path: an absolute name or a
// way up.
func clean(v any) string {
	s := fmt.Sprint(v)
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") {
		return "../" + s
	}
	return s
}

// context accepts a build context: a directory of the project, or an address
// that the Docker daemon downloads from.
func (c *checker) context(v string) error {
	for _, p := range []string{"https://", "docker-image://", "service:"} {
		if strings.HasPrefix(v, p) && !strings.Contains(v, "$") {
			return nil
		}
	}
	if err := c.path(v); err != nil {
		return fmt.Errorf("build: %w", err)
	}
	return nil
}

// path accepts a relative path that stays in the project, also through links.
func (c *checker) path(v any) error {
	s, ok := v.(string)
	if !ok || s == "" {
		return errors.New("cale lipsă")
	}
	bad := fmt.Errorf("calea %s nu e permisă (doar căi relative din proiect)", s)
	if strings.ContainsAny(s, "$\\:") || strings.HasPrefix(s, "~") || filepath.IsAbs(s) || !filepath.IsLocal(s) {
		return bad
	}
	// What exists of it; the rest is made by Docker.
	p := filepath.Join(c.dir, s)
	for {
		_, err := os.Lstat(p)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) || p == c.dir {
			return bad
		}
		p = filepath.Dir(p)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return bad
	}
	for _, r := range c.roots {
		if real == r || strings.HasPrefix(real, r+"/") {
			return nil
		}
	}
	return bad
}

// Binds are the directories and files of the project that its containers
// mount, relative to it: their data lives there. The whole project is not one.
func (p *ComposeProject) Binds() []string { return p.binds(false) }

// WriteBinds are the Binds that a container may write.
func (p *ComposeProject) WriteBinds() []string { return p.binds(true) }

func (p *ComposeProject) binds(writable bool) []string {
	var out []string
	for _, s := range p.Services {
		for _, v := range s.Volumes {
			src, ro := "", false
			switch x := v.(type) {
			case string:
				if f := strings.Split(x, ":"); len(f) == 3 {
					ro = slices.Contains(strings.Split(f[2], ","), "ro")
				}
				if a, _, ok := strings.Cut(x, ":"); ok && strings.HasPrefix(a, ".") {
					src = a
				}
			case map[string]any:
				if x["type"] == "bind" {
					src, _ = x["source"].(string)
				}
				ro, _ = x["read_only"].(bool)
			}
			if writable && ro {
				continue
			}
			if src = filepath.ToSlash(filepath.Clean(src)); src != "." && filepath.IsLocal(src) {
				out = append(out, src)
			}
		}
	}
	return out
}

// ReadBinds are the Binds of the compose file in dir, without the checks of
// ParseCompose: none when there is no such file.
func ReadBinds(dir string) ([]string, error) {
	kind, file := DetectBuild(dir)
	if kind != "compose" {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, err
	}
	var p ComposeProject
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %v", file, err)
	}
	return p.Binds(), nil
}
