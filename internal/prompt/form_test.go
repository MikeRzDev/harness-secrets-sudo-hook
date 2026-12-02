package prompt

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

var testForm = Form{Title: "t", Text: "Host: h\n" + evil, Fields: []string{"Passphrase of SSH key ~/.ssh/id", "Sudo password of bob on h"}}

func TestFormDialog(t *testing.T) {
	d := testForm.dialog()
	if d.Kind != KindForm || !d.Hidden || !reflect.DeepEqual(d.Fields, testForm.Fields) ||
		!reflect.DeepEqual(d.Buttons, []string{"Cancel", "OK"}) || d.Default != 1 || d.Cancel != 0 || d.check() != nil {
		t.Fatalf("%+v", d)
	}
	for name, bad := range map[string]Dialog{
		"no fields":         {Kind: KindForm, Buttons: d.Buttons, Default: 1, Cancel: 0, Seconds: 9},
		"fields on an ask":  {Kind: KindAsk, Fields: []string{"x"}, Buttons: d.Buttons, Default: 1, Cancel: 0, Seconds: 9},
		"too many fields":   {Kind: KindForm, Fields: []string{"a", "b", "c", "d", "e"}, Buttons: d.Buttons, Default: 1, Seconds: 9},
		"label of two rows": {Kind: KindForm, Fields: []string{"a\nb"}, Buttons: d.Buttons, Default: 1, Seconds: 9},
		"empty label":       {Kind: KindForm, Fields: []string{" "}, Buttons: d.Buttons, Default: 1, Seconds: 9},
	} {
		if bad.check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// One form, one dialog: psudo.app and osascript on macOS, zenity on Linux.
// kdialog and ssh-askpass draw one field at a time, so AskForm asks field by
// field there.
func TestFormSelection(t *testing.T) {
	d := testForm.dialog()
	for _, tc := range []struct {
		e     Env
		draws bool
		want  string
	}{
		{env("darwin", "", "", ""), true, osascript},
		{env("linux", ":0", "", "zenity"), true, "/usr/bin/zenity"},
		{env("linux", ":0", "", "kdialog"), false, ""},
		{env("linux", ":0", "", "ssh-askpass"), false, ""},
		{env("linux", "", "", "zenity"), false, ""},
	} {
		if tc.e.drawsForms() != tc.draws {
			t.Errorf("%s %v: drawsForms %v", tc.e.GOOS, tc.e.Find("zenity"), !tc.draws)
		}
		if tc.draws {
			if got := names(t, tc.e, d); !reflect.DeepEqual(got, []string{tc.want}) {
				t.Errorf("backends %q", got)
			}
		}
	}
}

func TestOsascriptForm(t *testing.T) {
	d := testForm.dialog()
	b := osascriptFormBackend(d)
	// The script is fixed; every part of the dialog is an argument after it.
	want := append([]string{"-l", "JavaScript", "-e", macForm, "t", d.Text, "90", "1", "0", "2"}, append(d.Fields, d.Buttons...)...)
	if !reflect.DeepEqual(b.args, want) || strings.Contains(macForm, "Sudo") {
		t.Fatalf("args %q", b.args)
	}
	for _, tc := range []struct {
		out  string
		code int
		want Result
	}{
		{`A{"b":1,"a":["p w","s|x"]}` + "\n", 0, Result{Outcome: Answered, Button: 1, Answers: []string{"p w", "s|x"}}},
		{`A{"b":1,"a":["only one"]}`, 0, Result{Outcome: Refused}},
		{"R\n", 0, Result{Outcome: Refused}},
		{"T\n", 0, Result{Outcome: TimedOut}},
		{"", 1, Result{Outcome: Refused}},
	} {
		if got := b.parse([]byte(tc.out), tc.code); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: %+v", tc.out, got)
		}
	}
}

func TestZenityForm(t *testing.T) {
	d := testForm.dialog()
	b := zenityFormBackend("/usr/bin/zenity", d)
	text := strings.ReplaceAll(pangoEscape(d.Text), `\`, `\\`)
	want := []string{"--forms", "--title=t", "--text=" + text, "--separator=\n", "--timeout=90",
		"--cancel-label=Cancel", "--ok-label=OK", "--add-password=" + d.Fields[0], "--add-password=" + d.Fields[1]}
	if !reflect.DeepEqual(b.args, want) {
		t.Fatalf("args %q", b.args)
	}
	if r := b.parse([]byte("p w\ns|x\n"), 0); !reflect.DeepEqual(r.Answers, []string{"p w", "s|x"}) || r.Outcome != Answered {
		t.Fatalf("%+v", r)
	}
	if r := b.parse([]byte("\n\n"), 0); !reflect.DeepEqual(r.Answers, []string{"", ""}) {
		t.Fatalf("empty fields %+v", r)
	}
	if r := b.parse([]byte("one\n"), 0); r.Outcome != Refused {
		t.Fatalf("short %+v", r)
	}
	if r := b.parse(nil, 5); r.Outcome != TimedOut {
		t.Fatalf("timeout %+v", r)
	}
	if r := b.parse(nil, 1); r.Outcome != Refused {
		t.Fatalf("cancel %+v", r)
	}
}

func TestAskForm(t *testing.T) {
	e := env("darwin", "", "", "")
	e.Run = func(context.Context, string, []string, []byte) ([]byte, int, error) {
		return []byte(`A{"b":1,"a":["","s"]}`), 0, nil
	}
	got, err := e.AskForm(context.Background(), testForm)
	if err != nil || len(got) != 2 || got[0] == nil || string(got[1]) != "s" {
		t.Fatalf("%q %v", got, err)
	}
	e.Run = func(context.Context, string, []string, []byte) ([]byte, int, error) { return []byte("R"), 0, nil }
	if _, err := e.AskForm(context.Background(), testForm); !errors.Is(err, ErrCancelled) {
		t.Fatalf("refused: %v", err)
	}
	// kdialog: one dialog per field, in order, each naming its field.
	k := env("linux", ":0", "", "kdialog")
	var texts []string
	k.Run = func(_ context.Context, _ string, args []string, _ []byte) ([]byte, int, error) {
		texts = append(texts, args[len(args)-1])
		return []byte("answer\n"), 0, nil
	}
	got, err = k.AskForm(context.Background(), testForm)
	if err != nil || len(got) != 2 || len(texts) != 2 || !strings.Contains(texts[1], "Sudo password of bob on h (2 of 2)") {
		t.Fatalf("%q %v %q", got, err, texts)
	}
}
