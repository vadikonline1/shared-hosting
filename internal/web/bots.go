package web

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/vadikonline1/shared-hosting/internal/bots"
	"github.com/vadikonline1/shared-hosting/internal/store"
)

type botKindView struct {
	bots.Kind
	On bool
}

func botKinds(on bots.Set) []botKindView {
	var out []botKindView
	for _, k := range bots.Kinds {
		out = append(out, botKindView{k, on.Has(k.Key)})
	}
	return out
}

// botNames is a choice in words.
func botNames(on bots.Set) string {
	var out []string
	for _, k := range bots.Kinds {
		if on.Has(k.Key) {
			out = append(out, k.Name)
		}
	}
	if len(out) == 0 {
		return "nimeni nu e blocat"
	}
	return "blochează " + strings.Join(out, ", ")
}

type botSumView struct {
	store.BotSum
	KindName string
}

// botSums are the robots seen in the last 7 days on a site ("" = all).
func (s *Server) botSums(slug string) []botSumView {
	list, _ := s.Store.BotSums(slug, time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -6))
	var out []botSumView
	for _, b := range list {
		v := botSumView{BotSum: b, KindName: b.Kind}
		for _, k := range bots.Kinds {
			if k.Key == b.Kind {
				v.KindName = k.Name
			}
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) botData(site *store.Site, data map[string]any) {
	_, own := bots.Parse(site.Bots)
	data["BotOwn"], data["BotServer"] = own, botNames(s.Sites.BotDefault())
	data["BotKinds"], data["BotSums"] = botKinds(s.Sites.BotSet(site)), s.botSums(site.Slug)
	data["BotRobots"], data["BotCounted"] = bots.Robots, s.Shield != nil
}

func formBots(r *http.Request) bots.Set {
	_ = r.ParseForm()
	return bots.Clean(r.PostForm["kind"])
}

// siteBotsSave saves which robots a site refuses.
func (s *Server) siteBotsSave(w http.ResponseWriter, r *http.Request) {
	site, ok := s.siteFromPath(w, r)
	if !ok {
		return
	}
	set, inherit := formBots(r), r.FormValue("mode") != "own"
	err := s.Sites.SetSiteBots(site.ID, set, inherit)
	msg := "Site-ul urmează alegerea serverului"
	if !inherit {
		msg = "Pe acest site: " + botNames(set)
	}
	back(w, r, fmt.Sprintf("/sites/%d#bots", site.ID), err, msg)
}
