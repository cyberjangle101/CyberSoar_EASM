package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg" // logos may be JPEG
	"image/png"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Report branding: the organisation's logo and colour at the top of the PDF report
// (Settings → Report branding). The logo is decoded and written again as a plain PNG, so
// nothing else that was in the uploaded file is kept or served.

const (
	metaReportLogo   = "report_logo"   // base64 of the re-encoded PNG
	metaReportColour = "report_colour" // #rrggbb
	defaultColour    = "#102a43"       // pdfNavy

	maxLogoUpload = 500 << 10
	maxLogoSide   = 2000
	maxLogoStored = 2 << 20
)

// Branding is what the report shows besides its content.
type Branding struct {
	Logo   []byte // PNG, nil when none
	Colour string // #rrggbb
}

var reColour = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func parseColour(s string) (rgb, bool) {
	if !reColour.MatchString(s) {
		return rgb{}, false
	}
	n, err := strconv.ParseUint(s[1:], 16, 32)
	if err != nil {
		return rgb{}, false
	}
	return rgb{int(n >> 16), int(n >> 8 & 255), int(n & 255)}, true
}

// luminance is the relative luminance WCAG uses to compare colours.
func (c rgb) luminance() float64 {
	lin := func(v int) float64 {
		f := float64(v) / 255
		if f <= 0.03928 {
			return f / 12.92
		}
		return math.Pow((f+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c.r) + 0.7152*lin(c.g) + 0.0722*lin(c.b)
}

// contrast is the WCAG contrast ratio of two colours (1 to 21; 4.5 is readable text).
func contrast(a, b rgb) float64 {
	x, y := a.luminance(), b.luminance()
	if x < y {
		x, y = y, x
	}
	return (x + 0.05) / (y + 0.05)
}

// parseLogo turns an uploaded picture (base64, with or without a data: prefix) into a clean PNG.
func parseLogo(s string) ([]byte, error) {
	if strings.HasPrefix(s, "data:") {
		_, s, _ = strings.Cut(s, ",")
	}
	s = strings.TrimSpace(s)
	if base64.StdEncoding.DecodedLen(len(s)) > maxLogoUpload+3 {
		return nil, fmt.Errorf("the picture is larger than %d KB", maxLogoUpload>>10)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("the picture did not arrive in one piece; choose the file again")
	}
	// The size is read from the header first, so a small file cannot unpack into a huge picture.
	cfg, kind, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || (kind != "png" && kind != "jpeg") {
		return nil, errors.New("the file is not a PNG or JPEG picture")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > maxLogoSide || cfg.Height > maxLogoSide {
		return nil, fmt.Errorf("the picture is %d by %d pixels; at most %d by %d", cfg.Width, cfg.Height, maxLogoSide, maxLogoSide)
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("the picture is damaged")
	}
	b := img.Bounds()
	out := image.NewNRGBA(image.Rect(0, 0, b.Dx(), b.Dy())) // one simple 8-bit format, whatever came in
	for y := 0; y < b.Dy(); y++ {
		for x := 0; x < b.Dx(); x++ {
			out.Set(x, y, color.NRGBAModel.Convert(img.At(b.Min.X+x, b.Min.Y+y)))
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, out); err != nil {
		return nil, err
	}
	if buf.Len() > maxLogoStored {
		return nil, errors.New("the picture has too much detail for a logo; use a smaller one")
	}
	return buf.Bytes(), nil
}

// LoadBranding returns the saved logo and colour, defaults for what is not set.
func (s *Store) LoadBranding() (Branding, error) {
	b := Branding{Colour: defaultColour}
	c, ok, err := s.getMeta(metaReportColour)
	if err != nil {
		return b, err
	}
	if ok && reColour.MatchString(c) {
		b.Colour = c
	}
	l, ok, err := s.getMeta(metaReportLogo)
	if err != nil || !ok || l == "" {
		return b, err
	}
	if raw, derr := base64.StdEncoding.DecodeString(l); derr == nil {
		b.Logo = raw
	}
	return b, nil
}

// brandingView is the current branding for the Settings page. LogoTag changes with the logo, so a
// browser never shows the previous one.
func (s *Server) brandingView() map[string]any {
	b, err := s.store.LoadBranding()
	if err != nil {
		s.log.Warn("could not read the report branding", "err", err)
	}
	tag := ""
	if b.Logo != nil {
		sum := sha256.Sum256(b.Logo)
		tag = hex.EncodeToString(sum[:6])
	}
	return map[string]any{"Colour": b.Colour, "LogoTag": tag}
}

// brandingSave stores the colour and, when one was chosen, the logo.
func (s *Server) brandingSave(w http.ResponseWriter, r *http.Request, sess *Session) {
	fail := func(msg string) {
		s.flash(sess, "bad", "Branding not saved: "+msg+".")
		http.Redirect(w, r, "/settings#branding", http.StatusSeeOther)
	}
	colour := strings.ToLower(strings.TrimSpace(r.PostFormValue("colour")))
	if !reColour.MatchString(colour) {
		fail("the colour must look like " + defaultColour)
		return
	}
	note := "colour " + colour
	if up := r.PostFormValue("logo"); strings.TrimSpace(up) != "" {
		logo, err := parseLogo(up)
		if err != nil {
			fail(err.Error())
			return
		}
		if err := s.store.setMeta(metaReportLogo, base64.StdEncoding.EncodeToString(logo)); err != nil {
			s.serverError(w, r, sess, err)
			return
		}
		note += ", new logo"
	}
	if err := s.store.setMeta(metaReportColour, colour); err != nil {
		s.serverError(w, r, sess, err)
		return
	}
	s.audit(sess, r, "report.branding", "", note)
	s.flash(sess, "good", "Branding saved. The next PDF report uses it.")
	http.Redirect(w, r, "/settings#branding", http.StatusSeeOther)
}

// brandingReset goes back to the plain report.
func (s *Server) brandingReset(w http.ResponseWriter, r *http.Request, sess *Session) {
	for k, v := range map[string]string{metaReportLogo: "", metaReportColour: defaultColour} {
		if err := s.store.setMeta(k, v); err != nil {
			s.serverError(w, r, sess, err)
			return
		}
	}
	s.audit(sess, r, "report.branding", "", "logo removed, default colour")
	s.flash(sess, "good", "The logo was removed and the default colour is back.")
	http.Redirect(w, r, "/settings#branding", http.StatusSeeOther)
}

// brandingLogo serves the logo for the report page and Settings.
func (s *Server) brandingLogo(w http.ResponseWriter, r *http.Request, sess *Session) {
	b, err := s.store.LoadBranding()
	if err != nil {
		s.serverError(w, r, sess, err)
		return
	}
	if b.Logo == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b.Logo))
}
