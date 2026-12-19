// quevu-remote makes the keys and the tokens of a channel of
// quevu-remote, to be handed over by hand.
//
//	quevu-remote key -id 2 -days 90
//	quevu-remote key -id 2 -until 2027-03-01
//	quevu-remote token -name panel -can view,operate
//
// A key is one line, the same for the two machines. A token is two: the
// token itself, for whoever calls, and its grant, for whoever accepts,
// which does not let anybody call.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	qremote "github.com/pablo-botella/quevu-remote"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "key":
		err = key(os.Args[2:])
	case "token":
		err = token(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `quevu-remote makes the keys and the tokens of a channel.

  quevu-remote key   -id N  (-days D | -until DAY)
  quevu-remote token -name NAME  [-can word,word]  [-until DAY]

A day is like 2027-03-01, its first moment in UTC, or a moment like
2027-03-01T00:00:00Z.
`)
	os.Exit(2)
}

// until reads when something ends: so many days from now, or a day.
func until(days int, day string) (time.Time, error) {
	switch {
	case day != "" && days != 0:
		return time.Time{}, fmt.Errorf("-days or -until, not both")
	case day != "":
		return qremote.ParseEnd(day)
	case days > 0:
		return time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour).Truncate(time.Second), nil
	}
	return time.Time{}, nil
}

func key(args []string) error {
	fs := flag.NewFlagSet("key", flag.ExitOnError)
	id := fs.Uint("id", 1, "the number of the key")
	days := fs.Int("days", 0, "how many days it is good for")
	day := fs.String("until", "", "the day, or the moment, from which it is no longer good")
	fs.Parse(args)
	end, err := until(*days, *day)
	if err != nil {
		return err
	}
	if end.IsZero() {
		return fmt.Errorf("a key has an end: -days or -until")
	}
	if !end.After(time.Now()) {
		return fmt.Errorf("%s is past", end.Format(time.RFC3339))
	}
	k, err := qremote.NewKey(uint32(*id), end)
	if err != nil {
		return err
	}
	fmt.Println(k)
	return nil
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	name := fs.String("name", "", "who will call with it")
	can := fs.String("can", "", "what it may do, with commas: view,operate,logs or words of the program")
	days := fs.Int("days", 0, "how many days it is good for")
	day := fs.String("until", "", "the day, or the moment, from which it is no longer good")
	fs.Parse(args)
	end, err := until(*days, *day)
	if err != nil {
		return err
	}
	var words []string
	if *can != "" {
		words = strings.Split(*can, ",")
	}
	secret, g, err := qremote.NewToken(*name, words...)
	if err != nil {
		return err
	}
	g.Expires = end
	fmt.Println("token", secret)
	fmt.Println("grant", g)
	return nil
}
