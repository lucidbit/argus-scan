package detect

import (
	"slices"
	"testing"
)

func response(uri string, status int, size int64) Request {
	r := hit(uri, curl, 0)
	r.Status, r.Size = status, size
	return r
}

func analyze(e *Engine, reqs ...Request) *Exposure {
	events, _ := e.annotate(reqs, true)
	return exposure(events)
}

func TestResponseEvidence(t *testing.T) {
	e := testEngine(t)
	x := analyze(e, response("/.env", 200, 812), response("/.git/config", 404, 812), response("/view?file=../../../../etc/passwd", 200, 2310), response("/backup/site.tar.gz", 200, 900))
	if !slices.Equal(x.Kinds, []string{"passwords and API keys", "files from the server", "backups"}) || len(x.Leaks) != 3 || x.Sent != 4022 {
		t.Errorf("%+v", x)
	}
	x = analyze(e, response("/api/fetch?url=http://169.254.169.254/latest/meta-data/", 200, 1200), response("/fetch?url=http://example.com/", 200, 3400))
	if !slices.Equal(x.Kinds, []string{"cloud keys"}) || *x.Leaks[0].Attack != "ssrf" {
		t.Errorf("%+v", x)
	}
	x = analyze(e, response("/item?id=1%20UNION%20SELECT%20null", 200, 4000), response("/item?id=1%20AND%201%3D1", 403, 100), response(varied[1], 200, 900))
	if len(x.Leaks) != 1 || *x.Leaks[0].Attack != "sqli" || x.Leaks[0].Kind != "database data" {
		t.Error(x.Leaks)
	}
}

func TestSamePageAndNormalAnswers(t *testing.T) {
	e := testEngine(t)
	for _, tc := range [][]Request{
		{response("/", 200, 5120), response("/.env", 200, 5120), response("/admin", 200, 5120), response("/api/v1/users", 200, 5120)},
		{response("/x-does-not-exist", 200, 777), response("/.env", 200, 777)},
		{response("/.env", 200, 2)},
	} {
		if x := analyze(e, tc...); x.Found || len(x.Users) != 0 || x.Statuses[200] != 1 {
			t.Errorf("%+v", x)
		}
	}
	x := analyze(e, response("/search?q=shoes", 200, 5680), response("/search?q=red%20hat", 200, 5702), response(varied[0], 200, 5790), response(varied[2], 200, 48200))
	if len(x.Leaks) != 1 || *x.Leaks[0].Size != 48200 {
		t.Error(x.Leaks)
	}
}

func TestAccountAndLargeResponses(t *testing.T) {
	e := testEngine(t)
	x := analyze(e, response("/api/v1/users", 200, 18402), response("/api/v1/users/7", 200, 640), response("/users/alice.json", 200, 812), response("/profile?email=bob@example.com", 200, 1290), response("/users/sign_in", 200, 3300), response("/members/carol", 404, 0), response("/static/users.js", 200, 7700), response("/api/graphql", 200, 900645), response("/app.js", 200, 300000), response("/users", 200, 5635))
	if len(x.Users) != 1 || x.Users[0].Path != "/api/v1/users" || !slices.Equal(x.Accounts, []string{"7", "alice", "bob@example.com"}) || x.Found {
		t.Errorf("%+v", x)
	}
	if len(x.Large) != 1 || x.Large[0].Path != "/api/graphql" {
		t.Error(x.Large)
	}
}

func TestTokensAndLoggedUsers(t *testing.T) {
	e := testEngine(t)
	key := response("/api/orders?access_token=abcd1234efgh5678", 200, 900)
	key.User = "svc"
	refused := key
	refused.Status = 401
	login := response("/login", 302, 0)
	login.Method = "POST"
	missing := login
	missing.Status = 404
	x := analyze(e, key, refused, response("/x?password=%27%20OR%201%3D1", 200, 900), login, missing)
	if len(x.Tokens) != 1 || x.Tokens[0].Masked != "abcd... (16 characters)" || x.Tokens[0].Requests != 2 || x.Tokens[0].Accepted != 1 || *x.Tokens[0].Name != "access_token" {
		t.Error(x.Tokens)
	}
	if x.SignedIn["svc"] != 1 || x.Tried["svc"] != 1 || x.Functions["log in"] != 1 {
		t.Errorf("%+v", x)
	}
	if !slices.Equal(x.Kinds, []string{"database data", "URL tokens"}) {
		t.Error(x.Kinds)
	}
	r := hit("/a?%1b%5b2J%e2%80%aesession_token=abcdefgh12345678", curl, 0)
	if got := tokens(&r); len(got) != 1 || got[0].name != `\x1b[2J\u202esession_token` {
		t.Error(got)
	}
}
