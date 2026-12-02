package prompt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Form asks for several hidden answers in one dialog: the passphrase of an
// SSH key together with the sudo password, for example.
type Form struct {
	Title   string
	Text    string
	Fields  []string // the label of each answer, in order
	Timeout time.Duration
}

// FormAsker returns one answer per field, in order, or ErrNoProvider /
// ErrCancelled.
type FormAsker func(ctx context.Context, f Form) ([][]byte, error)

// maxFields bounds a form: one field per locked SSH key and one for sudo.
const maxFields = 4

// dialog is the dialog for a Form: like an answer dialog, with a hidden
// field per label. OK is the default button and Cancel the cancel button.
func (f Form) dialog() Dialog {
	return Dialog{Kind: KindForm, Title: f.Title, Text: fitText(f.Text), Hidden: true, Fields: f.Fields,
		Buttons: []string{askCancel, askOK}, Default: 1, Cancel: 0, Seconds: seconds(f.Timeout)}
}

// AskForm shows the form. Where no dialog program here can draw several
// fields in one dialog (kdialog, ssh-askpass), it asks for each field in a
// dialog of its own, in order.
func (e Env) AskForm(ctx context.Context, f Form) ([][]byte, error) {
	d := f.dialog()
	if err := d.check(); err != nil {
		return nil, err
	}
	if !e.drawsForms() {
		return AskEach(ctx, e.Ask, f)
	}
	r, err := e.show(ctx, d)
	if err != nil {
		return nil, err
	}
	return r.answers(d)
}

// AskEach asks for each field of f in a dialog of its own, with ask.
func AskEach(ctx context.Context, ask Asker, f Form) ([][]byte, error) {
	if len(f.Fields) == 0 || len(f.Fields) > maxFields {
		return nil, errors.New("a form needs 1 to 4 fields")
	}
	answers := make([][]byte, 0, len(f.Fields))
	for i, label := range f.Fields {
		text := f.Text + "\n\n" + label
		if len(f.Fields) > 1 {
			text += fmt.Sprintf(" (%d of %d)", i+1, len(f.Fields))
		}
		a, err := ask(ctx, Request{Title: f.Title, Text: text, Timeout: f.Timeout})
		if err != nil {
			Zero(answers...)
			return nil, err
		}
		answers = append(answers, a)
	}
	return answers, nil
}

// Zero overwrites answers that are no longer needed.
func Zero(answers ...[]byte) {
	for _, a := range answers {
		for i := range a {
			a[i] = 0
		}
	}
}

// drawsForms reports whether a dialog program here shows a form in one
// dialog: psudo.app and osascript on macOS, zenity on Linux.
func (e Env) drawsForms() bool {
	switch e.GOOS {
	case "darwin":
		return true
	case "linux":
		return (e.Getenv("DISPLAY") != "" || e.Getenv("WAYLAND_DISPLAY") != "") && e.Find("zenity") != ""
	}
	return false
}

// answers turns a Result into what AskForm returns: one answer per field,
// each non-nil (an empty field is an empty answer).
func (r Result) answers(d Dialog) ([][]byte, error) {
	switch r.Outcome {
	case Answered:
		if r.Button == d.Cancel || len(r.Answers) != len(d.Fields) {
			return nil, ErrCancelled
		}
		out := make([][]byte, len(r.Answers))
		for i, a := range r.Answers {
			if strings.ContainsAny(a, "\n\r\x00") {
				Zero(out...)
				return nil, ErrCancelled
			}
			out[i] = append([]byte{}, a...)
		}
		return out, nil
	case Unavailable:
		return nil, ErrNoProvider
	}
	return nil, ErrCancelled
}

// macForm is fixed JavaScript for osascript: AppleScript's display dialog
// has a single field. Every part of the Dialog arrives as an argv item (data,
// never code): title, text, seconds, the default and cancel buttons
// (0-based, -1 for none), the number of fields, the field labels, then the
// button labels. Like psudo.app, it adds the buttons right to left so they
// read in the Dialog's order, and gives Return and Escape to the buttons the
// Dialog names. It reports "T" when the dialog gave up, "R" when it was
// refused, or "A" and a JSON object with the button pressed and the answers.
const macForm = `ObjC.import('Cocoa');
function run(argv) {
	var title = argv[0], text = argv[1], seconds = parseInt(argv[2], 10);
	var def = parseInt(argv[3], 10), cancel = parseInt(argv[4], 10), n = parseInt(argv[5], 10);
	var labels = argv.slice(6, 6 + n), buttons = argv.slice(6 + n);
	var app = $.NSApplication.sharedApplication;
	app.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
	var alert = $.NSAlert.alloc.init;
	alert.messageText = title;
	alert.informativeText = text;
	alert.icon = $.NSImage.imageNamed($.NSImageNameCaution);
	var byIndex = [];
	for (var i = buttons.length - 1; i >= 0; i--) {
		var b = alert.addButtonWithTitle(buttons[i]);
		b.keyEquivalent = '';
		byIndex[i] = b;
	}
	byIndex[def].keyEquivalent = '\r';
	if (cancel >= 0) byIndex[cancel].keyEquivalent = '\x1b';
	var width = 340, row = 48;
	var view = $.NSView.alloc.initWithFrame($.NSMakeRect(0, 0, width, n * row));
	var fields = [];
	for (var j = 0; j < n; j++) {
		var y = (n - 1 - j) * row;
		var label = $.NSTextField.labelWithString(labels[j]);
		label.frame = $.NSMakeRect(0, y + 24, width, 18);
		var field = $.NSSecureTextField.alloc.initWithFrame($.NSMakeRect(0, y, width, 22));
		view.addSubview(label);
		view.addSubview(field);
		if (j > 0) fields[j - 1].nextKeyView = field;
		fields.push(field);
	}
	alert.accessoryView = view;
	alert.window.initialFirstResponder = fields[0];
	alert.window.level = $.NSFloatingWindowLevel;
	ObjC.registerSubclass({name: 'PsudoFormTimer', methods: {'giveUp:': {types: ['void', ['id']],
		implementation: function (t) { $.NSApp.abortModal; }}}});
	var timer = $.NSTimer.timerWithTimeIntervalTargetSelectorUserInfoRepeats(seconds,
		$.PsudoFormTimer.alloc.init, 'giveUp:', $(), false);
	$.NSRunLoop.currentRunLoop.addTimerForMode(timer, $.NSModalPanelRunLoopMode);
	app.activateIgnoringOtherApps(true);
	alert.layout;
	alert.window.center;
	var response = alert.runModal;
	timer.invalidate;
	if (response == $.NSModalResponseAbort) return 'T';
	var index = buttons.length - 1 - (response - $.NSAlertFirstButtonReturn);
	if (index < 0 || index >= buttons.length || index == cancel) return 'R';
	var answers = [];
	for (var k = 0; k < n; k++) answers.push(ObjC.unwrap(fields[k].stringValue));
	return 'A' + JSON.stringify({b: index, a: answers});
}`

// osascriptFormBackend shows a form with osascript.
func osascriptFormBackend(d Dialog) backend {
	args := []string{"-l", "JavaScript", "-e", macForm, d.Title, d.Text, strconv.Itoa(d.Seconds),
		strconv.Itoa(d.Default), strconv.Itoa(d.Cancel), strconv.Itoa(len(d.Fields))}
	args = append(append(args, d.Fields...), d.Buttons...)
	return backend{name: osascript, args: args, parse: func(out []byte, code int) Result {
		s := line(out)
		switch {
		case code != 0:
			return Result{Outcome: Refused}
		case s == "T":
			return Result{Outcome: TimedOut}
		case strings.HasPrefix(s, "A"):
			var v struct {
				B int      `json:"b"`
				A []string `json:"a"`
			}
			if json.Unmarshal([]byte(s[1:]), &v) == nil && len(v.A) == len(d.Fields) {
				return Result{Outcome: Answered, Button: v.B, Answers: v.A}
			}
		}
		return Result{Outcome: Refused}
	}}
}

// formSeparator separates zenity's answers. An answer never holds a newline
// (answers refuses one), so the split is exact.
const formSeparator = "\n"

// zenityFormBackend shows a form with zenity --forms. Its text is Pango
// markup after backslash escapes are processed (g_strcompress); its field
// labels are plain text. zenity exits 5 when it gives up.
func zenityFormBackend(p string, d Dialog) backend {
	text := strings.ReplaceAll(pangoEscape(d.Text), `\`, `\\`)
	args := []string{"--forms", "--title=" + d.Title, "--text=" + text,
		"--separator=" + formSeparator, "--timeout=" + strconv.Itoa(d.Seconds),
		"--cancel-label=" + d.Buttons[d.Cancel], "--ok-label=" + d.Buttons[d.Default]}
	for _, f := range d.Fields {
		args = append(args, "--add-password="+f)
	}
	return backend{name: p, args: args, parse: func(out []byte, code int) Result {
		switch code {
		case 0:
			answers := strings.Split(line(out), formSeparator)
			if len(answers) != len(d.Fields) {
				return Result{Outcome: Refused}
			}
			return Result{Outcome: Answered, Button: d.Default, Answers: answers}
		case 5:
			return Result{Outcome: TimedOut}
		}
		return Result{Outcome: Refused}
	}}
}
