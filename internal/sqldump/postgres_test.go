package sqldump

import (
	"io"
	"slices"
	"strings"
	"testing"
)

func TestPGSplitter(t *testing.T) {
	in := `-- PostgreSQL database dump; x
\restrict aB3

SET a = 'x;''y\';
/* one /* two; */ ; */ INSERT INTO "a;b" VALUES (E'q\'; w', $$;$$, $t$ $$;' $t$, a$1);
CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT CASE WHEN true THEN 1 END; SELECT 2; END;
CREATE RULE r AS ON INSERT TO t DO (DELETE FROM a; DELETE FROM b);
BEGIN; SELECT 1;END;
\unrestrict aB3
SELECT 2`
	want := []string{
		`SET a = 'x;''y\'`,
		`INSERT INTO "a;b" VALUES (E'q\'; w', $$;$$, $t$ $$;' $t$, a$1)`,
		`CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC SELECT CASE WHEN true THEN 1 END; SELECT 2; END`,
		`CREATE RULE r AS ON INSERT TO t DO (DELETE FROM a; DELETE FROM b)`,
		"BEGIN", "SELECT 1", "END", "SELECT 2",
	}
	s := newPGSplitter(strings.NewReader(in))
	var got []string
	for {
		q, err := s.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err, got)
		}
		got = append(got, q)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%d:\n%s", len(got), strings.Join(got, "\n"))
	}
	for _, bad := range []string{`\! id`, "SELECT 1 \\! id\n;", `\copy a from program 'id'`, "\\restrict a\\! id\n", "\\connect x\n", "SELECT 'cut"} {
		if _, err := newPGSplitter(strings.NewReader(bad)).next(); err == nil || err == io.EOF {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
