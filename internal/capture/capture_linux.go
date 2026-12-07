//go:build linux

// language: Go, file: agent/internal/capture/capture_linux.go
// O agente roda como root num serviço sem ambiente gráfico. Aqui descobrimos a
// sessão do usuário logado e capturamos pelo backend certo:
//   - Wayland (wlroots/Hyprland, sway): grim, um JPEG por invocação
//   - X11: ffmpeg x11grab
package capture

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type desktop struct {
	user       string
	home       string
	runtimeDir string
	wayland    string
	display    string
	xauthority string
}

// activeDesktop procura a sessão gráfica viva. Prefere Wayland; cai para X11.
func activeDesktop() *desktop {
	rtDirs, _ := filepath.Glob("/run/user/[0-9]*")
	sort.Sort(sort.Reverse(sort.StringSlice(rtDirs)))

	for _, rt := range rtDirs {
		wls, _ := filepath.Glob(rt + "/wayland-*")
		for _, w := range wls {
			if strings.HasSuffix(w, ".lock") {
				continue
			}
			d := &desktop{runtimeDir: rt, wayland: filepath.Base(w)}
			d.fillUser(filepath.Base(rt))
			d.fillDisplay()
			return d
		}
	}

	if d := (&desktop{}); d.fillDisplay() && d.display != "" {
		if out, err := exec.Command("loginctl", "list-sessions", "--no-legend").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				f := strings.Fields(line)
				if len(f) >= 3 {
					if u, err := user.Lookup(f[2]); err == nil {
						d.user = u.Username
						d.home = u.HomeDir
						if _, err := os.Stat(u.HomeDir + "/.Xauthority"); err == nil {
							d.xauthority = u.HomeDir + "/.Xauthority"
						}
						break
					}
				}
			}
		}
		return d
	}
	return nil
}

func (d *desktop) fillUser(uid string) {
	u, err := user.LookupId(uid)
	if err != nil {
		return
	}
	d.user = u.Username
	d.home = u.HomeDir
	if _, err := os.Stat(u.HomeDir + "/.Xauthority"); err == nil {
		d.xauthority = u.HomeDir + "/.Xauthority"
	}
}

func (d *desktop) fillDisplay() bool {
	xs, _ := filepath.Glob("/tmp/.X11-unix/X*")
	if len(xs) == 0 {
		return false
	}
	d.display = ":" + strings.TrimPrefix(filepath.Base(xs[0]), "X")
	return true
}

func probe() error {
	d := activeDesktop()
	if d == nil {
		return errors.New("sem sessão gráfica detectada (X11/Wayland)")
	}
	if d.wayland != "" {
		if _, err := exec.LookPath("grim"); err != nil {
			return fmt.Errorf("Wayland (%s) sem grim instalado", d.wayland)
		}
		return nil
	}
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		return fmt.Errorf("X11 (%s) sem ffmpeg instalado", d.display)
	}
	return nil
}

func captureLoop(stop <-chan struct{}, send func([]byte) error) {
	d := activeDesktop()
	if d == nil {
		return
	}
	if d.wayland != "" {
		grimLoop(stop, d, send)
		return
	}
	ffmpegLoop(stop, d, send)
}

// grimLoop tira um frame por vez. Cada JPEG é autocontido, então não há
// remontagem de stream e um frame perdido não trava o próximo.
func grimLoop(stop <-chan struct{}, d *desktop, send func([]byte) error) {
	env := append(os.Environ(),
		"XDG_RUNTIME_DIR="+d.runtimeDir,
		"WAYLAND_DISPLAY="+d.wayland,
	)
	if d.home != "" {
		env = append(env, "HOME="+d.home)
	}
	const frameEvery = 140 * time.Millisecond // ~7 fps
	for {
		start := time.Now()
		cmd := exec.Command("grim", "-t", "jpeg", "-q", "70", "-")
		cmd.Env = env
		out, err := cmd.Output()
		if err == nil && len(out) > 4 {
			if send(out) != nil {
				return
			}
		}
		if wait := frameEvery - time.Since(start); wait > 0 {
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
		} else {
			select {
			case <-stop:
				return
			default:
			}
		}
	}
}

func ffmpegLoop(stop <-chan struct{}, d *desktop, send func([]byte) error) {
	cmd := exec.Command("ffmpeg",
		"-hide_banner", "-loglevel", "error",
		"-f", "x11grab", "-framerate", "8", "-i", d.display,
		"-f", "mjpeg", "-q:v", "5", "-",
	)
	cmd.Env = append(os.Environ(), "DISPLAY="+d.display)
	if d.xauthority != "" {
		cmd.Env = append(cmd.Env, "XAUTHORITY="+d.xauthority)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	go func() {
		<-stop
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()
	splitJPEG(stdout, send)
	_ = cmd.Wait()
}
