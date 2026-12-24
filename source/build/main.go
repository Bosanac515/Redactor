// Redactor.exe: unpacks the bundled app once, then starts it without a console window.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed payload.zip
var payload []byte

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
)

func fail(text string) {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString("Redactor")
	user32.NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), 0x10)
	os.Exit(1)
}

// The first start takes a while, so show a small console with progress.
func progress() (func(done, total int), func()) {
	kernel32.NewProc("AllocConsole").Call()
	title, _ := syscall.UTF16PtrFromString("Redactor")
	kernel32.NewProc("SetConsoleTitleW").Call(uintptr(unsafe.Pointer(title)))
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return func(int, int) {}, func() {}
	}
	fmt.Fprint(out, "\n  Setting up Redactor. This happens once and takes a few seconds.\n\n")
	last := -1
	return func(done, total int) {
			if p := done * 100 / total; p != last {
				last = p
				fmt.Fprintf(out, "\r  %3d%%", p)
			}
		}, func() {
			out.Close()
			kernel32.NewProc("FreeConsole").Call()
		}
}

func unpack(target string) error {
	z, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return err
	}
	temp := fmt.Sprintf("%s.tmp%d", target, os.Getpid())
	defer os.RemoveAll(temp)
	step, end := progress()
	defer end()
	for i, f := range z.File {
		if !filepath.IsLocal(f.Name) {
			return fmt.Errorf("bad path %q", f.Name)
		}
		path := filepath.Join(temp, filepath.FromSlash(f.Name))
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		in, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.Create(path)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in) // also verifies the checksum of each file
		in.Close()
		if e := out.Close(); err == nil {
			err = e
		}
		if err != nil {
			return err
		}
		step(i+1, len(z.File))
	}
	for try := 0; ; try++ { // antivirus may briefly hold new files open
		err = os.Rename(temp, target)
		if err == nil || try == 20 {
			break
		}
		if _, e := os.Stat(target); e == nil { // a second copy finished first
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

func main() {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		fail("Windows did not say where to store app files (LOCALAPPDATA is not set).")
	}
	base = filepath.Join(base, "Redactor")
	sum := sha256.Sum256(payload)
	name := "app-" + hex.EncodeToString(sum[:8])
	target := filepath.Join(base, name)
	if _, err := os.Stat(target); err != nil {
		if err := os.MkdirAll(base, 0o700); err != nil {
			fail("Could not create " + base + "\n\n" + err.Error())
		}
		if err := unpack(target); err != nil {
			fail("Setup failed. Check that you have 500 MB free, then try again.\n\n" + err.Error())
		}
	}
	old, _ := filepath.Glob(filepath.Join(base, "app-*"))
	for _, dir := range old { // earlier versions; one that is still running simply stays
		if filepath.Base(dir) != name {
			os.RemoveAll(dir)
		}
	}
	logPath := filepath.Join(base, "startup-error.log")
	log, _ := os.Create(logPath)
	cmd := exec.Command(filepath.Join(target, "python", "pythonw.exe"), append([]string{"-E", "-s", filepath.Join(target, "app.py")}, os.Args[1:]...)...)
	cmd.Dir = target
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		fail("Could not start.\n\n" + err.Error())
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case err := <-ended:
		if err != nil {
			text, _ := os.ReadFile(logPath)
			if len(text) > 900 {
				text = text[len(text)-900:]
			}
			fail("Redactor stopped right after starting.\n\n" + string(text))
		}
	case <-time.After(20 * time.Second):
	}
}
