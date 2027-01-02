package sites

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vadikonline1/shared-hosting/internal/docker"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

// buildFromGit builds a Docker site from its app/ directory (filled by the
// Git deploy). With a compose file the whole project is started and done
// is true; with a Dockerfile the image is built and the caller runs it as
// the site's single container.
func (m *Manager) buildFromGit(ctx context.Context, site *store.Site) (done bool, err error) {
	dir := filepath.Join(m.OLS.SiteRoot(site.Domain), "app")
	kind, file := docker.DetectBuild(dir)
	switch kind {
	case "compose":
		return true, m.composeUp(ctx, site, file)
	case "dockerfile":
		tag := "hpapp-" + site.Slug + ":git"
		ctxTar := docker.TarDir(dir)
		defer ctxTar.Close()
		if err := m.Apps.Build(ctx, ctxTar, tag); err != nil {
			return false, err
		}
		port := site.ContainerPort
		if port == 0 {
			port = docker.DockerfilePort(dir)
		}
		if port == 0 {
			return false, errors.New("Dockerfile nu are EXPOSE: completează portul containerului în setările aplicației")
		}
		site.Image, site.ContainerPort, site.BuildKind = tag, port, "dockerfile"
		return false, m.Store.SetSiteBuild(site.ID, "git", "dockerfile", "", tag, port)
	}
	return false, fmt.Errorf("în repository (app/) nu există %v sau Dockerfile; fă întâi deploy din Git", docker.ComposeFiles)
}

func (m *Manager) composeFiles(site *store.Site, file string) []string {
	return []string{file, filepath.Join(m.GitWork, site.Slug+".override.yml")}
}

// composeUp starts a compose project. Only the web service is published,
// on 127.0.0.1:<site port>, which the site's domain is proxied to.
func (m *Manager) composeUp(ctx context.Context, site *store.Site, file string) error {
	if m.Compose == nil {
		return errors.New("docker compose nu e instalat pe server")
	}
	dir := filepath.Join(m.OLS.SiteRoot(site.Domain), "app")
	p, err := docker.ParseCompose(dir, file)
	if err != nil {
		return err
	}
	web, port, err := p.WebService(site.WebService)
	if err != nil {
		return err
	}
	if site.ContainerPort > 0 && (site.WebService != "" || port == 0) {
		port = site.ContainerPort
	}
	if port == 0 {
		return fmt.Errorf("nu știu pe ce port ascultă serviciul %s: adaugă ports/expose în compose sau completează portul", web)
	}
	p.NoCPULimit = m.noCPULimit(ctx, p)
	if err := os.WriteFile(filepath.Join(m.GitWork, site.Slug+".override.yml"), p.Override(web, site.HostPort, port), 0o600); err != nil {
		return err
	}
	docker.OpenProject(dir)
	// The single-container deploy may have run before: remove it.
	_ = m.Apps.Remove(ctx, "hpapp-"+site.Slug)
	if _, err := m.Compose.Run(ctx, dir, composeProject(site), m.composeFiles(site, file), "up", "-d", "--build", "--remove-orphans"); err != nil {
		return err
	}
	site.BuildKind, site.WebService = "compose", web
	return m.Store.SetSiteBuild(site.ID, "git", "compose", web, "", port)
}

// composeAction runs start/stop/restart/deploy for a compose site.
func (m *Manager) composeAction(ctx context.Context, site *store.Site, action string) error {
	if action == "deploy" {
		return m.Deploy(ctx, site.ID)
	}
	if action != "start" && action != "stop" && action != "restart" && action != "down" {
		return errors.New("acțiune necunoscută")
	}
	dir := filepath.Join(m.OLS.SiteRoot(site.Domain), "app")
	_, file := docker.DetectBuild(dir)
	if file == "" || m.Compose == nil {
		return errors.New("proiectul compose nu mai există în app/")
	}
	args := []string{action}
	if action == "down" {
		args = []string{"down", "--remove-orphans", "--volumes", "--rmi", "local"}
	}
	_, err := m.Compose.Run(ctx, dir, composeProject(site), m.composeFiles(site, file), args...)
	return err
}
