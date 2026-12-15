package mail

import "testing"

func TestSHA512CryptVectors(t *testing.T) {
	// From the specification.
	cases := []struct {
		salt   string
		rounds int
		pw     string
		want   string
	}{
		{"saltstring", -1, "Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"saltstringsaltstring", 10000, "Hello world!", "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"toolongsaltstring", 5000, "This is just a test", "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
		{"roundstoolow", 10, "the minimum number is still observed", "$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX."},
	}
	for _, c := range cases {
		if got := sha512Crypt([]byte(c.pw), c.salt, c.rounds); got != c.want {
			t.Errorf("%q: got %s\nwant %s", c.salt, got, c.want)
		}
	}
}

func TestHashAndCheck(t *testing.T) {
	h, err := HashPassword("parola-lunga-123")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "parola-lunga-123") || CheckPassword(h, "alta") {
		t.Fatalf("check failed for %s", h)
	}
}
