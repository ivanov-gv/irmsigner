package gui

import (
	"sync"

	"github.com/gotk3/gotk3/glib"
	"github.com/gotk3/gotk3/gtk"
)

// RequestPassOrSave asks for a certificate PIN and whether it may be saved.
func (g *gui) RequestPassOrSave(certTitle string) (string, bool) {
	type result struct {
		pin  string
		save bool
	}
	resultChan := make(chan result, 1)
	var window *gtk.Window
	var once sync.Once
	answer := func(value result) {
		once.Do(func() { resultChan <- value })
		if window != nil {
			window.Close()
		}
	}

	glib.IdleAdd(func() bool {
		var err error
		window, err = gtk.WindowNew(gtk.WINDOW_TOPLEVEL)
		if err != nil {
			answer(result{})
			return false
		}
		window.SetIcon(g.icon)
		window.Connect("destroy", func() {
			once.Do(func() { resultChan <- result{} })
		})
		window.Connect("delete-event", func() bool {
			answer(result{})
			return false
		})

		label, err := gtk.LabelNew(`IRMSigner requests your signature.
Please enter password for certificate:

` + certTitle)
		if err != nil {
			answer(result{})
			return false
		}
		label.SetHExpand(true)
		label.SetHAlign(gtk.ALIGN_START)

		passwordEntry, err := gtk.EntryNew()
		if err != nil {
			answer(result{})
			return false
		}
		passwordEntry.SetVisibility(false)
		passwordEntry.SetPlaceholderText("Certificate password")

		saveCheck, err := gtk.CheckButtonNewWithLabel("Save PIN")
		if err != nil {
			answer(result{})
			return false
		}

		signButton, err := gtk.ButtonNewWithLabel("Sign")
		if err != nil {
			answer(result{})
			return false
		}
		signButton.Connect("clicked", func() {
			pin, _ := passwordEntry.GetText()
			answer(result{pin: pin, save: saveCheck.GetActive()})
		})

		cancelButton, err := gtk.ButtonNewWithLabel("Cancel")
		if err != nil {
			answer(result{})
			return false
		}
		cancelButton.Connect("clicked", func() { answer(result{}) })

		image, err := gtk.ImageNewFromPixbuf(g.icon)
		if err != nil {
			answer(result{})
			return false
		}
		grid, err := gtk.GridNew()
		if err != nil {
			answer(result{})
			return false
		}
		grid.SetBorderWidth(10)
		grid.SetColumnSpacing(10)
		grid.SetRowSpacing(10)
		grid.SetHExpand(true)
		grid.SetVExpand(true)
		grid.SetOrientation(gtk.ORIENTATION_VERTICAL)
		grid.Attach(image, 0, 0, 1, 4)
		grid.Attach(label, 1, 0, 2, 1)
		grid.Attach(passwordEntry, 1, 1, 2, 1)
		grid.Attach(saveCheck, 1, 2, 2, 1)
		grid.Attach(signButton, 1, 3, 1, 1)
		grid.Attach(cancelButton, 2, 3, 1, 1)

		window.Add(grid)
		window.SetTransientFor(g.mainWin)
		window.SetModal(true)
		window.SetDefaultSize(250, 120)
		window.SetTitle("IRMSigner password")
		window.ShowAll()
		window.Present()
		passwordEntry.GrabFocus()
		return false
	})

	answerValue := <-resultChan
	return answerValue.pin, answerValue.save
}
