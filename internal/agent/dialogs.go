package agent

import "fmt"

// Texts of the Windows installer dialogs. They are shown to the person in
// front of the PC, so they follow the Windows display language; every other
// output (CLI, logs, server UI) stays English. English is the fallback for
// languages without a translation.

type dialogText int

const (
	dlgInstalled        dialogText = iota // version, server URL
	dlgAlreadyInstalled                   // version, server URL
	dlgNoConfig
	dlgInstallFailed // error
	dlgConfirmRemove
	dlgRemoveFailed // error
	dlgRemoved
)

var dialogTexts = map[string]map[dialogText]string{
	"en": {
		dlgInstalled: "The installation of the Inventory Agent %s was successful.\n\n" +
			"From now on this computer regularly sends inventory and health data " +
			"(hardware, software, security status, disk health) to:\n%s\n\n" +
			"Data is only read – nothing on this computer is controlled remotely.",
		dlgAlreadyInstalled: "The Inventory Agent %s is installed.\n\n" +
			"This computer regularly sends inventory and health data to:\n%s",
		dlgNoConfig: "This file contains no server configuration.\n\n" +
			"Please download the installer from your Inventory server (Settings → Install agents).",
		dlgInstallFailed: "The installation failed:\n\n%s",
		dlgConfirmRemove: "Remove the Inventory Agent from this computer?",
		dlgRemoveFailed:  "Removing the agent failed:\n\n%s",
		dlgRemoved:       "The Inventory Agent was removed. This computer no longer sends data.",
	},
	"de": {
		dlgInstalled: "Die Installation des Inventory Agent %s war erfolgreich.\n\n" +
			"Dieser Computer sendet ab jetzt regelmäßig Inventar- und Zustandsdaten " +
			"(Hardware, Software, Sicherheitsstatus, Festplattenzustand) an:\n%s\n\n" +
			"Es werden nur Daten gelesen – auf diesem Computer wird nichts ferngesteuert.",
		dlgAlreadyInstalled: "Der Inventory Agent %s ist installiert.\n\n" +
			"Dieser Computer sendet regelmäßig Inventar- und Zustandsdaten an:\n%s",
		dlgNoConfig: "Diese Datei enthält keine Serverkonfiguration.\n\n" +
			"Bitte laden Sie das Installationsprogramm von Ihrem Inventory-Server herunter " +
			"(Settings → Install agents).",
		dlgInstallFailed: "Die Installation ist fehlgeschlagen:\n\n%s",
		dlgConfirmRemove: "Den Inventory Agent von diesem Computer entfernen?",
		dlgRemoveFailed:  "Das Entfernen ist fehlgeschlagen:\n\n%s",
		dlgRemoved:       "Der Inventory Agent wurde entfernt. Dieser Computer sendet keine Daten mehr.",
	},
}

// dialogLanguage maps a Windows LANGID to a language with dialog texts.
func dialogLanguage(langID uint16) string {
	switch langID & 0x3ff { // primary language
	case 0x07:
		return "de"
	}
	return "en"
}

// dialogMsg returns the text in the given language (English if missing).
func dialogMsg(lang string, t dialogText, args ...any) string {
	s, ok := dialogTexts[lang][t]
	if !ok {
		s = dialogTexts["en"][t]
	}
	if len(args) == 0 {
		return s
	}
	return fmt.Sprintf(s, args...)
}
