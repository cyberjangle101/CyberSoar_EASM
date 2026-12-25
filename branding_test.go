package main

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/url"
	"strings"
	"testing"
)

func testPicture(t testing.TB, w, h int, asJPEG bool) string {
	t.Helper()
	m := image.NewPaletted(image.Rect(0, 0, w, h), color.Palette{color.Transparent, color.RGBA{200, 30, 30, 255}})
	for i := range m.Pix {
		m.Pix[i] = uint8(i % 2)
	}
	var b bytes.Buffer
	var err error
	if asJPEG {
		err = jpeg.Encode(&b, m, nil)
	} else {
		err = png.Encode(&b, m)
	}
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

func TestParseLogo(t *testing.T) {
	raw, _ := base64.StdEncoding.DecodeString(testPicture(t, 40, 20, false))
	trailer := base64.StdEncoding.EncodeToString(append(raw, []byte("<script>alert(1)</script>")...))
	for name, in := range map[string]string{"png": testPicture(t, 40, 20, false), "jpeg as data URL": "data:image/jpeg;base64," + testPicture(t, 40, 20, true), "png with a tail": trailer} {
		out, err := parseLogo(in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		cfg, kind, err := image.DecodeConfig(bytes.NewReader(out))
		if err != nil || kind != "png" || cfg.Width != 40 || cfg.Height != 20 || bytes.Contains(out, []byte("script")) {
			t.Errorf("%s: not a clean PNG: %v %s %+v", name, err, kind, cfg)
		}
	}
	for name, in := range map[string]string{
		"empty": "", "not base64": "%%%", "text": base64.StdEncoding.EncodeToString([]byte("hello")),
		"svg":       base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)),
		"too wide":  testPicture(t, maxLogoSide+1, 1, false),
		"too large": strings.Repeat("A", maxLogoUpload*2), "cut short": testPicture(t, 400, 400, false)[:120],
	} {
		if _, err := parseLogo(in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestReportBranding(t *testing.T) {
	e := newWebEnv(t)
	e.addTarget("example.test", "")
	admin := e.browser()
	admin.setup("admin", "correct horse battery")
	if c, _, _ := e.signedIn("ana", RoleAnalyst).post("/settings/branding", url.Values{"colour": {"#000000"}}); c != 403 {
		t.Errorf("analyst changed the branding: %d", c)
	}
	_, plain, _ := admin.get("/report.pdf")
	for _, bad := range []url.Values{{"colour": {"red"}}, {"colour": {"#12345"}}, {"colour": {"#123456"}, "logo": {"bm90IGEgcGljdHVyZQ=="}}} {
		admin.post("/settings/branding", bad)
		if b, _ := e.store.LoadBranding(); b.Logo != nil || b.Colour != defaultColour {
			t.Fatalf("%v accepted: %+v", bad, b)
		}
	}
	if c, _, _ := admin.get("/report/logo.png"); c != 404 {
		t.Errorf("logo without one saved: %d", c)
	}

	// a light and a dark colour, and names far longer than the title band
	st, _ := e.store.LoadSettings()
	st.OrgName = strings.Repeat("Wide Organisation Name ", 5)
	e.saveSettings(st)
	for _, col := range []string{"#ffe066", "#0F766E"} {
		admin.post("/settings/branding", url.Values{"colour": {col}, "logo": {testPicture(t, 300, 60, false)}})
		b, _ := e.store.LoadBranding()
		if b.Colour != strings.ToLower(col) || b.Logo == nil {
			t.Fatalf("not saved: %s %d bytes", b.Colour, len(b.Logo))
		}
		c, pdf, _ := admin.get("/report.pdf")
		if c != 200 || !strings.HasPrefix(pdf, "%PDF") || !strings.Contains(pdf, "/Subtype /Image") || strings.Contains(plain, "/Subtype /Image") {
			t.Errorf("%s: the logo is not in the PDF (%d)", col, c)
		}
	}
	if _, body, _ := admin.get("/report"); !strings.Contains(body, `src="/report/logo.png"`) {
		t.Error("the report page does not show the logo")
	}
	// a colour change alone keeps the logo
	admin.post("/settings/branding", url.Values{"colour": {"#101010"}})
	if b, _ := e.store.LoadBranding(); b.Logo == nil || b.Colour != "#101010" {
		t.Error("changing the colour lost the logo")
	}
	admin.post("/settings/branding/reset", nil)
	if b, _ := e.store.LoadBranding(); b.Logo != nil || b.Colour != defaultColour {
		t.Error("reset did not restore the defaults")
	}
	if _, au, _ := admin.get("/audit"); strings.Count(au, "report.branding") != 4 {
		t.Error("branding changes are not all in the audit log")
	}
	// a damaged stored logo must not cost anyone the report
	if _, err := RenderReportPDF(&Report{Scope: "x", Brand: Branding{Logo: []byte("damaged"), Colour: "junk"}}, "test"); err != nil {
		t.Errorf("report with a damaged logo: %v", err)
	}
}

func TestContrast(t *testing.T) {
	white, black := rgb{255, 255, 255}, rgb{0, 0, 0}
	if c := contrast(white, black); c < 20.9 || c > 21.1 {
		t.Errorf("black on white = %.2f", c)
	}
	// whatever the band colour, the title is readable in white or in the dark ink (3 is the limit for large text)
	for r := 0; r < 256; r += 15 {
		for g := 0; g < 256; g += 15 {
			for b := 0; b < 256; b += 15 {
				band := rgb{r, g, b}
				if contrast(band, white) < 4.5 && contrast(band, pdfInk) < 3 {
					t.Fatalf("unreadable title on %v", band)
				}
			}
		}
	}
}

// FuzzReportLogo: an uploaded file is refused or becomes a small, valid PNG that the PDF can hold.
func FuzzReportLogo(f *testing.F) {
	for _, b := range []bool{false, true} {
		raw, _ := base64.StdEncoding.DecodeString(testPicture(f, 9, 7, b))
		f.Add(raw)
	}
	f.Add([]byte("GIF89a"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		out, err := parseLogo(base64.StdEncoding.EncodeToString(raw))
		if err != nil {
			return
		}
		cfg, kind, err := image.DecodeConfig(bytes.NewReader(out))
		if err != nil || kind != "png" || cfg.Width > maxLogoSide || cfg.Height > maxLogoSide || len(out) > maxLogoStored {
			t.Fatalf("bad stored logo: %v %s %+v", err, kind, cfg)
		}
	})
}
