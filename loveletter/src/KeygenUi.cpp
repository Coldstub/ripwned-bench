// RIPwned - https://t.me/ripwned
// @imwfso
// loveletter — keygen-style question window (Win98 look, borderless bitmap skin)
//
// A 480x360 borderless Win98 window, the size a 98-era keygen actually shipped
// at. Vertical stack:
//
//   caption bar        18 px   navy gradient, bold title, hand-drawn close box
//   picture band      250 px   the girl, baked 216-colour and dithered
//   readout row        22 px   sunken navy bar with the rainbow question
//                                + [Yes] [No]
//   control panel      45 px   Name / Product / Generate / About / Exit
//   ticker             19 px   black bar, scrolling greetz
//
// The picture is an EYE-LEVEL crop: the source is a 1346x2048 pencil portrait
// whose face spans source rows 880 (brow) to 1380 (chin) - 500 rows. At the
// 474 px band width the whole source width scales by 0.352, so 250 px of band
// is 710 source rows: enough for the face plus forehead, never the whole head.
// tools/retro_bg.py owns that crop (source rows 770..1480).
//
// Period-correct rendering, not "period-inspired":
//   * the picture is a 216-colour (6x6x6) ordered-dithered asset baked
//     offline by tools/retro_bg.py at the exact pixel size of the band, so
//     it is blitted 1:1 - no HALFTONE, no bilinear smearing, no smooth
//     gradients anywhere in the picture;
//   * all text is drawn with NONANTIALIASED_QUALITY, so glyph edges are
//     hard pixels like the Windows 98 raster fonts;
//   * the hearts are GDI-rasterised polygon masks: aliased by definition,
//     faded by a per-sprite alpha rather than a soft PNG alpha edge.
//
// Timer-driven GDI effects (33 ms): sine-bobbing rainbow question text, a
// scrolling greetz ticker, and hearts drifting up the picture margins.
// Classic controls come from linking /MANIFEST:NO (no comctl32 v6 theme).
//
// No registration happens: Generate only shows a toy key in the hand-drawn
// Win98 message box. Music is not implemented (optional hook).
//
// Resources (src\KeygenUi.rc): 1 ICON app.ico, 101 RCDATA girl.png (WIC-decoded).
// Build: rc /nologo /fo build\KeygenUi.res src\KeygenUi.rc
//        cl /std:c++20 /EHsc /O2 /MT src\KeygenUi.cpp build\KeygenUi.res
//           /link /MANIFEST:NO gdi32.lib ole32.lib windowscodecs.lib
//
// No msimg32: GradientFill and AlphaBlend are both gone. The caption is a flat
// fill and the heart fade is a stipple drop-out, so every pixel the UI paints
// is an exact 216-colour palette entry - an alpha blend would not be.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <wincodec.h>
#include <wchar.h>
#include <cmath>
#include <vector>

#include "Config.h"
#include "KeygenUi.h"
#include "Util.h"

namespace
{
    constexpr int   kIdIcon  = 1;      // src\KeygenUi.rc
    constexpr int   kIdGirl  = 101;
    constexpr int   WIN_W    = 480;    // period-correct keygen size (R2R batch: 480x360)
    constexpr int   WIN_H    = 360;
    constexpr int   FRAME    = 3;      // 2px raised edge + 1px face
    constexpr int   CAP_H    = 18;     // caption bar
    constexpr int   IMG_W    = 474;    // picture band (matches the baked asset 1:1)
    constexpr int   IMG_H    = 250;
    constexpr int   QROW_H   = 22;     // readout row: question bar + Yes / No
    constexpr int   PANEL_H  = 45;     // control panel
    constexpr int   TICKER_H = 19;
    constexpr int   ROW_H    = 20;     // control row height
    constexpr UINT  TIMER_MS = 33;     // ~30 fps
    constexpr int   HEARTS   = 12;

    // The face occupies band columns 104..378 (measured from the baked PNG:
    // the eye band has ink from col 108 to col 372). Hearts live in the two
    // margins and are clamped into them, so they never cross the eyes.
    constexpr int   FACE_L = 104;
    constexpr int   FACE_R = 378;

    constexpr const wchar_t* kAppTitle = L"loveletter v1.0";
    constexpr const wchar_t* kPresents = L"- TEAM LOVELETTER PRESENTS -";
    constexpr const wchar_t* kQuestion = L"if i was lonely, would you come back";
    constexpr const wchar_t* kTicker   =
        L"if i say loved you would you say it back?   ~   loveletter keygen v1.0   ~   "
        L"TEAM LOVELETTER All Stars <3   ~   greetz to every lonely heart on this box   ~   "
        L"[Yes] she stays quiet   ~   [No] find out   ~   ";

    enum { ID_COMBO = 1001, ID_NAME, ID_PRESENTS, ID_GEN, ID_ABOUT, ID_EXIT, ID_YES, ID_NO };

    constexpr COLORREF kHeartColors[5] = {
        RGB(255, 105, 180), RGB(255, 20, 147), RGB(255, 182, 193), RGB(220, 20, 60), RGB(255, 160, 180) };

    struct Frame98 { BOOL Active, Pressed, Tracking; };
    struct Heart   { float X, Y, Speed, Sway, Phase; int SizeIdx, Color, LaneLo, LaneHi; };
    struct Layout  { RECT Image, Question, Panel, Ticker; };

    HINSTANCE      g_inst = NULL;
    HBITMAP        g_bg = NULL;        // decoded picture (32bpp BGRA, top-down)
    HBITMAP        g_layer = NULL;     // picture band + panel, painted once
    HFONT          g_font, g_bold, g_big;
    HWND           g_main = NULL, g_presents = NULL, g_lastFocus = NULL;
    Layout         g_lo;
    UINT           g_tick = 0;
    UINT           g_seed = 0xC0FFEE;
    std::vector<Heart> g_hearts(HEARTS);
    int            g_choice = 0;          // 0 dismissed, 1 yes, -1 no
    bool           g_done = false;

    // own message box state
    const wchar_t* g_msgTitle = NULL;
    const wchar_t* g_msgText = NULL;
    RECT           g_msgTextRect = {0};
    bool           g_msgDone = false;

    // ---- tiny helpers --------------------------------------------------------
    static UINT rng(UINT n)
    {
        g_seed = g_seed * 214013u + 2531011u;
        return (g_seed >> 16) % n;
    }

    // The 216-colour palette: 6 levels per channel. Every colour this UI
    // paints by hand (hearts, rainbow text, ticker, readout) is snapped to
    // it, so the screen stays inside the palette a 256-colour VGA card would
    // have had - no off-palette blends anywhere.
    static COLORREF quantCube(COLORREF c)
    {
        const auto q = [](int v) { return ((v * 5 + 127) / 255) * 51; };
        return RGB(q(GetRValue(c)), q(GetGValue(c)), q(GetBValue(c)));
    }

    static COLORREF hsvToRgb(int h, double s, double v)
    {
        // h in degrees, s/v in 0..1 -> GDI COLORREF, snapped to the cube
        double c = v * s, hh = (h % 360) / 60.0, x = c * (1 - std::fabs(std::fmod(hh, 2) - 1));
        double r = 0, g = 0, b = 0;
        switch (static_cast<int>(hh)) {
        case 0: r = c; g = x; break;   case 1: r = x; g = c; break;
        case 2: g = c; b = x; break;   case 3: g = x; b = c; break;
        case 4: r = x; b = c; break;   default: r = c; b = x; break;
        }
        double m = v - c;
        return quantCube(RGB(static_cast<int>((r + m) * 255), static_cast<int>((g + m) * 255), static_cast<int>((b + m) * 255)));
    }

    // Windows 98 UI face: MS Sans Serif 8pt. On a real 98 box this maps to
    // the raster "MS Sans Serif"; everywhere else Microsoft Sans Serif is the
    // metric-compatible stand-in. NONANTIALIASED_QUALITY is what matters:
    // it keeps the glyph edges hard instead of smoothing them.
    static HFONT mkFont(int px, int weight)
    {
        return CreateFontW(-px, 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                           CLIP_DEFAULT_PRECIS, NONANTIALIASED_QUALITY, DEFAULT_PITCH | FF_SWISS,
                           L"Microsoft Sans Serif");
    }

    // ---- resources -------------------------------------------------------------
    // girl.png lives as RCDATA; WIC decodes it into a top-down 32bpp DIB section.
    static HBITMAP loadGirl()
    {
        HRSRC r = FindResourceW(g_inst, MAKEINTRESOURCEW(kIdGirl), MAKEINTRESOURCEW(10));   // 10 = RT_RCDATA
        if (!r) return NULL;
        HGLOBAL g = LoadResource(g_inst, r);
        DWORD n = SizeofResource(g_inst, r);
        BYTE* p = static_cast<BYTE*>(LockResource(g));
        if (!g || !p || !n) return NULL;

        HBITMAP bmp = NULL;
        IWICImagingFactory* f = NULL;
        IWICStream* s = NULL;
        IWICBitmapDecoder* d = NULL;
        IWICBitmapFrameDecode* fr = NULL;
        IWICFormatConverter* c = NULL;
        if (SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&f))) &&
            SUCCEEDED(f->CreateStream(&s)) &&
            SUCCEEDED(s->InitializeFromMemory(p, n)) &&             // not copied: resource memory stays mapped
            SUCCEEDED(f->CreateDecoderFromStream(s, NULL, WICDecodeMetadataCacheOnLoad, &d)) &&
            SUCCEEDED(d->GetFrame(0, &fr)) &&
            SUCCEEDED(f->CreateFormatConverter(&c)) &&
            SUCCEEDED(c->Initialize(fr, GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone,
                                    NULL, 0.0, WICBitmapPaletteTypeCustom)))
        {
            UINT w = 0, h = 0;
            c->GetSize(&w, &h);
            BITMAPINFO bi = {0};
            bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bi.bmiHeader.biWidth = static_cast<LONG>(w);
            bi.bmiHeader.biHeight = -static_cast<LONG>(h);           // top-down
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            HDC sc = GetDC(NULL);
            void* bits = NULL;
            bmp = CreateDIBSection(sc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
            ReleaseDC(NULL, sc);
            if (bmp && FAILED(c->CopyPixels(NULL, w * 4, w * h * 4, static_cast<BYTE*>(bits))))
            {
                DeleteObject(bmp);
                bmp = NULL;
            }
        }
        if (c) c->Release();
        if (fr) fr->Release();
        if (d) d->Release();
        if (s) s->Release();
        if (f) f->Release();
        return bmp;
    }

    // ---- geometry --------------------------------------------------------------
    static RECT captionRect(RECT wr)  { return { FRAME, FRAME, wr.right - FRAME, FRAME + CAP_H }; }
    static RECT closeRect(RECT wr)
    {
        RECT c = captionRect(wr);
        return { c.right - 2 - 16, c.top + 2, c.right - 2, c.top + 2 + 14 };
    }

    static void layoutInit(int w, int h)
    {
        const int imgTop = FRAME + CAP_H;
        g_lo.Image = { FRAME, imgTop, FRAME + IMG_W, imgTop + IMG_H };
        g_lo.Question = { FRAME, imgTop + IMG_H, FRAME + 330, imgTop + IMG_H + QROW_H };
        const int panelTop = imgTop + IMG_H + QROW_H;
        g_lo.Panel = { FRAME, panelTop, w - FRAME, panelTop + PANEL_H };
        g_lo.Ticker = { FRAME, h - FRAME - TICKER_H, w - FRAME, h - FRAME };
    }

    // ---- drawing: frame ---------------------------------------------------------
    // flat fill (opaque: Win 98 had no per-pixel alpha)
    static void fillSolid(HDC dc, RECT r, COLORREF color)
    {
        HBRUSH b = CreateSolidBrush(color);
        FillRect(dc, &r, b);
        DeleteObject(b);
    }

    // Win98 caption: flat navy, bold white title, hand-drawn close button.
    // A gradient title bar is Windows 2000+, not 98 - and a gradient is also
    // off-palette by construction, so the flat fill keeps every pixel inside
    // the 216-colour cube.
    static void drawCaption98(HDC dc, RECT wr, const Frame98* f, const wchar_t* title)
    {
        RECT c = captionRect(wr);
        fillSolid(dc, c, f->Active ? RGB(0, 0, 128) : RGB(128, 128, 128));

        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, f->Active ? RGB(255, 255, 255) : RGB(64, 64, 64));
        HGDIOBJ of = SelectObject(dc, g_bold);
        RECT t = c;
        t.left += 4; t.right -= 22;
        DrawTextW(dc, title, -1, &t, DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS | DT_NOPREFIX);
        SelectObject(dc, of);

        RECT x = closeRect(wr);
        DrawFrameControl(dc, &x, DFC_CAPTION, DFCS_CAPTIONCLOSE | (f->Pressed ? DFCS_PUSHED : 0));
    }

    // The picture is baked at exactly the band size, so the normal path is a
    // 1:1 blit. The fallback (someone drops in a differently sized picture)
    // still scales with COLORONCOLOR - nearest neighbour, never HALFTONE,
    // so the dither grid survives instead of being smeared away.
    static void drawBackground(HDC dc, RECT r)
    {
        const int dw = r.right - r.left, dh = r.bottom - r.top;
        if (!g_bg)
        {
            fillSolid(dc, r, quantCube(RGB(0, 51, 102)));
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, quantCube(RGB(204, 204, 204)));
            HGDIOBJ of = SelectObject(dc, g_font);
            RECT t = r; t.left += 8; t.top += 6;
            DrawTextW(dc, L"girl.png resource missing", -1, &t, DT_LEFT | DT_TOP | DT_SINGLELINE);
            SelectObject(dc, of);
            return;
        }
        BITMAP bm = {0};
        GetObjectW(g_bg, sizeof bm, &bm);
        const int sw = bm.bmWidth, sh = bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight;

        HDC s = CreateCompatibleDC(dc);
        HGDIOBJ o = SelectObject(s, g_bg);
        if (sw == dw && sh == dh)
        {
            BitBlt(dc, r.left, r.top, dw, dh, s, 0, 0, SRCCOPY);
        }
        else
        {
            // fallback (a differently sized asset): cover-fit the source and
            // scale with nearest neighbour - never HALFTONE, the dither grid
            // has to survive the resize.
            const double sc = std::max(static_cast<double>(dw) / static_cast<double>(sw), static_cast<double>(dh) / static_cast<double>(sh));
            const int cw = static_cast<int>(sw * sc), ch = static_cast<int>(sh * sc);
            const int cx = (sw - cw / 2) / 2, cy = (sh - ch / 2) / 2;
            SetStretchBltMode(dc, COLORONCOLOR);
            SetBrushOrgEx(dc, 0, 0, NULL);
            StretchBlt(dc, r.left, r.top, dw, dh, s, cx, cy, cw, ch, SRCCOPY);
        }
        SelectObject(s, o);
        DeleteDC(s);
    }

    // picture band + control panel: painted once, blitted every frame
    static void ensureLayer(HDC dc)
    {
        if (g_layer) return;
        RECT wr = { 0, 0, WIN_W, WIN_H };
        HDC s = CreateCompatibleDC(dc);
        HBITMAP px = CreateCompatibleBitmap(dc, WIN_W, WIN_H);
        HGDIOBJ o = SelectObject(s, px);
        FillRect(s, &wr, GetSysColorBrush(COLOR_3DFACE));
        RECT e = wr;
        DrawEdge(s, &e, EDGE_RAISED, BF_RECT);
        drawBackground(s, g_lo.Image);
        RECT p = g_lo.Panel;
        DrawEdge(s, &p, EDGE_RAISED, BF_RECT);
        RECT t = g_lo.Ticker;
        HBRUSH tb = CreateSolidBrush(RGB(0, 0, 0));
        FillRect(s, &t, tb);
        DeleteObject(tb);
        SelectObject(s, o);
        DeleteDC(s);
        g_layer = px;
    }

    // ---- drawing: hearts --------------------------------------------------------
    // GDI polygon fills into a DIB are aliased by definition, so the heart
    // mask is a hard 0/1 bitmap - the period-correct sprite. The fade is a
    // per-sprite alpha, not a soft edge baked into the shape.
    static constexpr int kHeartSizes[3] = { 12, 16, 20 };
    static constexpr int kHeartPts = 28;
    // 4x4 Bayer threshold, 0..16 - the same matrix the offline dither uses
    static constexpr BYTE BAYER4[16] = { 0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5 };
    static POINT  g_heartUnit[kHeartPts];
    static BYTE*  g_heartMask[3] = {0};      // size*size bytes, 1 = inside the heart

    static void heartInit()
    {
        // classic parametric heart, normalized to +-160 tenths with the tip at the bottom
        for (int i = 0; i < kHeartPts; i++)
        {
            const double t = 6.28318530718 * i / kHeartPts;
            const double x = 16.0 * std::pow(std::sin(t), 3);
            const double y = 13 * std::cos(t) - 5 * std::cos(2 * t) - 2 * std::cos(3 * t) - std::cos(4 * t);
            g_heartUnit[i] = { static_cast<LONG>(std::lround(x * 10)), static_cast<LONG>(std::lround((-y + 6) * 10)) };
        }
    }

    static void makeHeartMask(int sizeIdx)
    {
        const int S = kHeartSizes[sizeIdx];
        BITMAPINFO bi = {0};
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = S;
        bi.bmiHeader.biHeight = -S;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        HDC sc = GetDC(NULL);
        void* bits = NULL;
        HBITMAP tmp = CreateDIBSection(sc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        ReleaseDC(NULL, sc);
        if (!tmp) return;

        // sentinel fill so the polygon coverage can be read back
        DWORD* px = static_cast<DWORD*>(bits);
        for (int i = 0; i < S * S; i++) px[i] = 0x00030201u;      // BGRA (1,2,3)

        double minX = 1e9, maxX = -1e9, minY = 1e9, maxY = -1e9;
        for (int i = 0; i < kHeartPts; i++)
        {
            minX = std::min(minX, static_cast<double>(g_heartUnit[i].x));
            maxX = std::max(maxX, static_cast<double>(g_heartUnit[i].x));
            minY = std::min(minY, static_cast<double>(g_heartUnit[i].y));
            maxY = std::max(maxY, static_cast<double>(g_heartUnit[i].y));
        }
        const double k = (S * 0.94) / (maxX - minX);
        const double ox = (minX + maxX) / 2.0, oy = (minY + maxY) / 2.0;

        HDC dc = CreateCompatibleDC(NULL);
        HGDIOBJ ob = SelectObject(dc, tmp);
        POINT pts[kHeartPts];
        for (int i = 0; i < kHeartPts; i++)
        {
            pts[i].x = static_cast<LONG>(std::lround((g_heartUnit[i].x - ox) * k + S / 2.0));
            pts[i].y = static_cast<LONG>(std::lround((g_heartUnit[i].y - oy) * k + S / 2.0));
        }
        HBRUSH w = CreateSolidBrush(RGB(255, 255, 255));
        HGDIOBJ ow = SelectObject(dc, w), op = SelectObject(dc, GetStockObject(NULL_PEN));
        Polygon(dc, pts, kHeartPts);
        SelectObject(dc, ow);
        SelectObject(dc, op);
        DeleteObject(w);
        SelectObject(dc, ob);
        DeleteDC(dc);

        BYTE* mask = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, static_cast<SIZE_T>(S) * S));
        if (mask)
        {
            for (int i = 0; i < S * S; i++)
                mask[i] = ((px[i] & 0x00FFFFFFu) == 0x00FFFFFFu) ? 1 : 0;   // painted -> inside
            g_heartMask[sizeIdx] = mask;
        }
        DeleteObject(tmp);
    }

    static void heartSpritesInit()
    {
        heartInit();
        for (int i = 0; i < 3; i++) makeHeartMask(i);
    }

    static void heartSpritesFree()
    {
        for (int i = 0; i < 3; i++)
        {
            if (g_heartMask[i]) { HeapFree(GetProcessHeap(), 0, g_heartMask[i]); g_heartMask[i] = NULL; }
        }
    }

    // hearts live in the two margins of the picture band, never over the face
    static void heartSpawn(Heart* h, bool spread)
    {
        const RECT im = g_lo.Image;
        h->SizeIdx = static_cast<int>(rng(3));
        h->Color = static_cast<int>(rng(5));
        const int size = kHeartSizes[h->SizeIdx];
        const bool left = (rng(2) == 0);
        // lane bounds, in band columns, that clear the face
        h->LaneLo = left ? (im.left + 4) : (FACE_R + 6);
        h->LaneHi = left ? (FACE_L - 6) : (im.right - 4);
        if (h->LaneHi < h->LaneLo) h->LaneHi = h->LaneLo;
        h->X = static_cast<float>(h->LaneLo + static_cast<int>(rng(static_cast<UINT>(h->LaneHi - h->LaneLo + 1))));
        // a respawned heart enters from the bottom edge; the initial spawn is
        // spread over the band so they do not start out as a single row
        h->Y = spread ? static_cast<float>(im.bottom + size - static_cast<int>(rng(static_cast<UINT>(im.bottom - im.top))))
                      : static_cast<float>(im.bottom + size);
        h->Speed = 0.25f + static_cast<float>(rng(70)) / 100.0f;
        h->Sway = 5.0f + static_cast<float>(rng(8));
        h->Phase = static_cast<float>(rng(628)) / 100.0f;
    }

    static void heartsInit()
    {
        for (auto& h : g_hearts) heartSpawn(&h, true);
    }

    static void heartsTick()
    {
        for (auto& h : g_hearts)
        {
            h.Y -= h.Speed;
            if (h.Y < g_lo.Image.top) heartSpawn(&h, false);
        }
    }

    // draw one heart: hard-edged mask, stipple-faded, painted with an exact
    // palette colour. A fade in 256-colour days was a dither drop-out, not an
    // alpha blend - a blended pixel would leave the VGA palette, so the
    // sprite drops pixels through a 4x4 Bayer threshold instead.
    static void drawHeart(HDC dc, float cx, float cy, int sizeIdx, int color, BYTE fade)
    {
        if (fade == 0 || !g_heartMask[sizeIdx]) return;
        const int S = kHeartSizes[sizeIdx];
        const BYTE* mask = g_heartMask[sizeIdx];
        const COLORREF col = quantCube(kHeartColors[color]);
        const int x0 = static_cast<int>(std::lround(cx - S / 2.0f)), y0 = static_cast<int>(std::lround(cy - S / 2.0f));
        for (int y = 0; y < S; y++)
        {
            for (int x = 0; x < S; x++)
            {
                if (!mask[y * S + x]) continue;
                if (BAYER4[(y & 3) * 4 + (x & 3)] >= fade) continue;      // stipple drop-out
                SetPixelV(dc, x0 + x, y0 + y, col);
            }
        }
    }

    static void drawHearts(HDC dc)
    {
        const RECT im = g_lo.Image;
        for (const auto& h : g_hearts)
        {
            // the sway is clamped into the lane so a heart never slides over
            // the face
            float x = h.X + static_cast<float>(std::sin(g_tick * 0.05 + h.Phase) * h.Sway);
            const int half = kHeartSizes[h.SizeIdx] / 2 + 1;
            if (x < static_cast<float>(h.LaneLo + half)) x = static_cast<float>(h.LaneLo + half);
            if (x > static_cast<float>(h.LaneHi - half)) x = static_cast<float>(h.LaneHi - half);
            // fade in over the first 26 px above the bottom edge, fade out
            // over the last 34 px at the top of the band
            const float inFromBottom = static_cast<float>(im.bottom + kHeartSizes[h.SizeIdx] - h.Y) / 26.0f;
            const float outAtTop = static_cast<float>(h.Y - im.top) / 34.0f;
            float a = inFromBottom < 1.0f ? inFromBottom : 1.0f;
            if (outAtTop < a) a = outAtTop;
            if (a > 1.0f) a = 1.0f;
            if (a <= 0.0f) continue;
            drawHeart(dc, x, h.Y, h.SizeIdx, h.Color, static_cast<BYTE>(std::lround(a * 16.0f)));
        }
    }

    // ---- drawing: panel, bars, text ---------------------------------------------
    static void drawBar(HDC dc, RECT r, COLORREF color)
    {
        fillSolid(dc, r, color);
        DrawEdge(dc, &r, BDR_SUNKENINNER, BF_RECT);
    }

    static void drawPanel(HDC dc)
    {
        const RECT p = g_lo.Panel;
        const int row1 = p.top + 3;                       // Name row
        const int row2 = p.top + 3 + ROW_H + 2;           // Product row
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, GetSysColor(COLOR_BTNTEXT));
        HGDIOBJ of = SelectObject(dc, g_font);
        TextOutW(dc, p.left + 10, row1 + 4, L"Name :", 6);
        TextOutW(dc, p.left + 10, row2 + 4, L"Product :", 9);
        SelectObject(dc, of);
    }

    // the question: each glyph bobs on a sine and cycles through the rainbow
    static void drawSineText(HDC dc)
    {
        const RECT r = g_lo.Question;
        drawBar(dc, r, quantCube(RGB(0, 0, 51)));
        const int len = static_cast<int>(wcslen(kQuestion));
        SetBkMode(dc, TRANSPARENT);
        HGDIOBJ of = SelectObject(dc, g_big);
        SIZE sz = {0};
        int total = 0;
        for (int i = 0; i < len; i++) { GetTextExtentPoint32W(dc, kQuestion + i, 1, &sz); total += sz.cx; }
        int x = r.left + (r.right - r.left - total) / 2;
        if (x < r.left + 6) x = r.left + 6;
        for (int i = 0; i < len; i++)
        {
            GetTextExtentPoint32W(dc, kQuestion + i, 1, &sz);
            const double ph = g_tick * 0.09 + i * 0.33;
            const int y = r.top + (r.bottom - r.top - sz.cy) / 2 + static_cast<int>(std::lround(4.0 * std::sin(ph)));
            SetTextColor(dc, hsvToRgb(static_cast<int>(g_tick * 3 + i * 7) % 360, 0.85, 1.0));
            TextOutW(dc, x, y, kQuestion + i, 1);
            x += sz.cx;
        }
        SelectObject(dc, of);
    }

    static void drawTicker(HDC dc)
    {
        const RECT r = g_lo.Ticker;
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, quantCube(RGB(255, 204, 238)));
        HGDIOBJ of = SelectObject(dc, g_font);
        RECT t = { 0, 0, 0, 0 };
        DrawTextW(dc, kTicker, -1, &t, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        const int tw = t.right + 40;
        const int x = r.right - static_cast<int>((g_tick * 2) % static_cast<UINT>(tw));
        const int y = r.top + (r.bottom - r.top - t.bottom) / 2;
        const int len = static_cast<int>(wcslen(kTicker));
        SaveDC(dc);
        IntersectClipRect(dc, r.left, r.top, r.right, r.bottom);
        TextOutW(dc, x, y, kTicker, len);
        TextOutW(dc, x + tw, y, kTicker, len);
        RestoreDC(dc, -1);
        SelectObject(dc, of);
    }

    // ---- painting ----------------------------------------------------------------
    static void paintFrame(HDC dc, RECT wr, const Frame98* f)
    {
        ensureLayer(dc);
        if (g_layer)
        {
            HDC s = CreateCompatibleDC(dc);
            HGDIOBJ o = SelectObject(s, g_layer);
            BitBlt(dc, 0, 0, WIN_W, WIN_H, s, 0, 0, SRCCOPY);
            SelectObject(s, o);
            DeleteDC(s);
        }
        else
            FillRect(dc, &wr, GetSysColorBrush(COLOR_3DFACE));
        drawHearts(dc);
        drawCaption98(dc, wr, f, kAppTitle);
        drawPanel(dc);
        drawSineText(dc);
        drawTicker(dc);
    }

    typedef void (*PaintFn)(HDC dc, RECT wr, const Frame98* f);
    static void bufferedPaint(HWND h, const Frame98* f, PaintFn fn)
    {
        PAINTSTRUCT ps = {0};
        HDC dc = BeginPaint(h, &ps);
        RECT wr = {0};
        GetClientRect(h, &wr);
        HDC m = CreateCompatibleDC(dc);
        HBITMAP mb = CreateCompatibleBitmap(dc, wr.right, wr.bottom);
        HGDIOBJ ob = SelectObject(m, mb);
        fn(m, wr, f);                                        // wr travels: a memory DC has no window
        BitBlt(dc, 0, 0, wr.right, wr.bottom, m, 0, 0, SRCCOPY);
        SelectObject(m, ob);
        DeleteObject(mb);
        DeleteDC(m);
        EndPaint(h, &ps);
    }

    // ---- shared frame behaviour: drag by caption, hand-made close button ---------
    static BOOL frame98Msg(HWND h, UINT m, WPARAM w, LPARAM l, Frame98* f, LRESULT* res)
    {
        RECT wr = {0};
        GetClientRect(h, &wr);
        RECT xr = closeRect(wr);
        switch (m)
        {
        case WM_NCHITTEST: {
            POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
            ScreenToClient(h, &p);
            RECT c = captionRect(wr);
            *res = (PtInRect(&c, p) && !PtInRect(&xr, p)) ? HTCAPTION : HTCLIENT;
            return TRUE;
        }
        case WM_ACTIVATE: {
            f->Active = LOWORD(w) != WA_INACTIVE;
            RECT cap = captionRect(wr);
            InvalidateRect(h, &cap, FALSE);
            return FALSE;                                   // caller finishes the focus work
        }
        case WM_LBUTTONDOWN: {
            POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
            if (!PtInRect(&xr, p)) return FALSE;
            f->Tracking = f->Pressed = TRUE;
            SetCapture(h);
            InvalidateRect(h, &xr, FALSE);
            *res = 0;
            return TRUE;
        }
        case WM_MOUSEMOVE:
            if (!f->Tracking) return FALSE;
            {
                POINT p = { GET_X_LPARAM(l), GET_Y_LPARAM(l) };
                const BOOL in = PtInRect(&xr, p);
                if (in != f->Pressed) { f->Pressed = in; InvalidateRect(h, &xr, FALSE); }
            }
            *res = 0;
            return TRUE;
        case WM_LBUTTONUP:
            if (!f->Tracking) return FALSE;
            {
                const BOOL fire = f->Pressed;
                f->Tracking = f->Pressed = FALSE;
                ReleaseCapture();
                InvalidateRect(h, &xr, FALSE);
                if (fire) PostMessageW(h, WM_CLOSE, 0, 0);
            }
            *res = 0;
            return TRUE;
        case WM_CAPTURECHANGED:
            if (f->Tracking) { f->Tracking = f->Pressed = FALSE; InvalidateRect(h, &xr, FALSE); }
            return FALSE;
        case WM_ERASEBKGND:
            *res = 1;
            return TRUE;
        }
        return FALSE;
    }

    static HWND mkControl(HWND parent, LPCWSTR cls, LPCWSTR txt, DWORD style, DWORD ex,
                          int x, int y, int w, int h, int id)
    {
        HWND c = CreateWindowExW(ex, cls, txt, WS_CHILD | WS_VISIBLE | style, x, y, w, h,
                                 parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), g_inst, NULL);
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
        return c;
    }

    // ---- own Win98 message box -----------------------------------------------------
    static void paintMsg(HDC dc, RECT wr, const Frame98* ff)
    {
        FillRect(dc, &wr, GetSysColorBrush(COLOR_3DFACE));            // the box body, as Win98 draws it
        RECT e = wr;
        DrawEdge(dc, &e, EDGE_RAISED, BF_RECT);
        drawCaption98(dc, wr, ff, g_msgTitle);
        // the app's own flat heart: the system IDI_INFORMATION is the glossy modern icon on 10/11
        DrawIconEx(dc, FRAME + 12, FRAME + CAP_H + 12, LoadIconW(g_inst, MAKEINTRESOURCEW(kIdIcon)),
                   32, 32, 0, NULL, DI_NORMAL);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, GetSysColor(COLOR_BTNTEXT));
        HGDIOBJ of = SelectObject(dc, g_font);
        RECT t = g_msgTextRect;
        DrawTextW(dc, g_msgText, -1, &t, DT_WORDBREAK | DT_NOPREFIX);
        SelectObject(dc, of);
    }

    static LRESULT CALLBACK msgProc(HWND h, UINT m, WPARAM w, LPARAM l)
    {
        static Frame98 f = { TRUE, FALSE, FALSE };
        LRESULT r = 0;
        if (frame98Msg(h, m, w, l, &f, &r)) return r;
        switch (m)
        {
        case WM_CREATE: {
            f = { TRUE, FALSE, FALSE };
            RECT wr = {0};
            GetClientRect(h, &wr);
            mkControl(h, L"BUTTON", L"OK", BS_DEFPUSHBUTTON | WS_TABSTOP, 0,
                      (wr.right - 75) / 2, wr.bottom - FRAME - 10 - 23, 75, 23, IDOK);
            return 0;
        }
        case WM_ACTIVATE:
            if (LOWORD(w) != WA_INACTIVE) SetFocus(GetDlgItem(h, IDOK));
            return 0;
        case WM_PAINT:
            bufferedPaint(h, &f, paintMsg);
            return 0;
        case WM_PRINTCLIENT: {                                      // PrintWindow / screen-share path
            RECT wr = {0};
            GetClientRect(h, &wr);
            paintMsg(reinterpret_cast<HDC>(w), wr, &f);
            return 0;
        }
        case WM_COMMAND:
            if (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL) { g_msgDone = true; return 0; }
            break;
        case WM_CLOSE:
            g_msgDone = true;
            return 0;
        }
        return DefWindowProcW(h, m, w, l);
    }

    static void msgBox98(HWND owner, const wchar_t* title, const wchar_t* text)
    {
        g_msgTitle = title;
        g_msgText = text;

        HDC dc = GetDC(owner);
        HGDIOBJ of = SelectObject(dc, g_font);
        RECT tr = { 0, 0, 360, 0 };
        DrawTextW(dc, text, -1, &tr, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        SelectObject(dc, of);
        ReleaseDC(owner, dc);

        const int tw = tr.right < 140 ? 140 : tr.right;
        const int W = FRAME * 2 + 12 + 32 + 12 + tw + 16;
        const int H = FRAME * 2 + CAP_H + 12 + tr.bottom + 14 + 23 + 10;
        const int tx = FRAME + 12 + 32 + 12;
        const int ty = FRAME + CAP_H + 12;
        g_msgTextRect = { tx, ty, tx + tw, ty + tr.bottom };

        RECT orc = {0};
        GetWindowRect(owner, &orc);
        const int x = orc.left + ((orc.right - orc.left) - W) / 2;
        const int y = orc.top + ((orc.bottom - orc.top) - H) / 2;

        MessageBeep(MB_ICONASTERISK);
        EnableWindow(owner, FALSE);
        HWND mw = CreateWindowExW(0, L"LoveLetterMsg98", title, WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN,
                                  x, y, W, H, owner, NULL, g_inst, NULL);
        g_msgDone = false;
        MSG msg = {0};
        while (!g_msgDone && GetMessageW(&msg, NULL, 0, 0))
        {
            if (!IsDialogMessageW(mw, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        }
        if (!g_msgDone) PostQuitMessage(static_cast<int>(msg.wParam));          // WM_QUIT arrived while modal

        EnableWindow(owner, TRUE);                                  // before destroy, or focus is lost
        SetActiveWindow(owner);
        DestroyWindow(mw);
    }

    // ---- main window ---------------------------------------------------------------
    static std::wstring nameFromEdit(HWND h)
    {
        const int n = GetWindowTextLengthW(GetDlgItem(h, ID_NAME));
        std::wstring s(static_cast<size_t>(n) + 1, L'\0');
        GetWindowTextW(GetDlgItem(h, ID_NAME), s.data(), n + 1);
        s.resize(static_cast<size_t>(n));
        return s;
    }

    // toy key: no registration, just a number shaped like a license
    static void generateKey(HWND h)
    {
        const std::wstring name = nameFromEdit(h);
        if (name.empty()) { msgBox98(h, L"loveletter keygen", L"Invalid name."); return; }
        const uint64_t h1 = util::fnv1a(name.c_str(), name.size() * sizeof(wchar_t));
        wchar_t line[192] = {0};
        swprintf(line, 192, L"License : LUV-%04X-%04X\nLicensed to : %s\n\n(toy key - nothing was written anywhere)",
                 static_cast<unsigned>((h1 >> 32) & 0xFFFF), static_cast<unsigned>(h1 & 0xFFFF), name.c_str());
        msgBox98(h, L"loveletter keygen", line);
    }

    static void buildUi(HWND h)
    {
        const RECT p = g_lo.Panel;
        const int row1 = p.top + 3;                       // Name row
        const int row2 = p.top + 3 + ROW_H + 2;           // Product row

        // Name edit, left column
        HWND name = mkControl(h, L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE,
                              p.left + 58, row1, 175, ROW_H, ID_NAME);
        wchar_t user[64] = {0};
        DWORD un = 64;
        if (GetUserNameW(user, &un)) SetWindowTextW(name, user);

        // Product combo, left column. The combo window is tall (the drop-down
        // list lives in the window height), but it is the LAST control in the
        // column so the open list falls over the ticker, never over a control.
        HWND combo = mkControl(h, L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, 0,
                               p.left + 58, row2, 175, 100, ID_COMBO);
        SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"loveletter v1.0"));
        SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"loveletter All Stars <3"));
        SendMessageW(combo, CB_SETCURSEL, 0, 0);

        // right column: the three action buttons. The column is anchored to
        // the panel's right edge, with a 2 px gap before the frame.
        const int bx = p.right - 238;
        mkControl(h, L"BUTTON", L"Generate", BS_DEFPUSHBUTTON | WS_TABSTOP, 0, bx, row1, 76, ROW_H, ID_GEN);
        mkControl(h, L"BUTTON", L"About",    BS_PUSHBUTTON    | WS_TABSTOP, 0, bx + 80, row1, 76, ROW_H, ID_ABOUT);
        mkControl(h, L"BUTTON", L"Exit",     BS_PUSHBUTTON    | WS_TABSTOP, 0, bx + 160, row1, 76, ROW_H, ID_EXIT);

        // the team banner sits under the right column
        g_presents = mkControl(h, L"EDIT", kPresents, ES_CENTER | ES_READONLY, WS_EX_CLIENTEDGE,
                               bx, row2, 238, ROW_H, ID_PRESENTS);

        // the two answers, on the readout row next to the question
        const RECT q = g_lo.Question;
        mkControl(h, L"BUTTON", L"Yes", BS_PUSHBUTTON    | WS_TABSTOP, 0, q.right + 4, q.top, 64, QROW_H, ID_YES);
        mkControl(h, L"BUTTON", L"No",  BS_DEFPUSHBUTTON | WS_TABSTOP, 0, q.right + 72, q.top, 64, QROW_H, ID_NO);
    }

    static LRESULT CALLBACK mainProc(HWND h, UINT m, WPARAM w, LPARAM l)
    {
        static Frame98 f = { TRUE, FALSE, FALSE };
        LRESULT r = 0;
        if (frame98Msg(h, m, w, l, &f, &r)) return r;
        switch (m)
        {
        case WM_CREATE:
            layoutInit(WIN_W, WIN_H);
            buildUi(h);
            heartsInit();
            SetTimer(h, 1, TIMER_MS, NULL);
            return 0;
        case WM_TIMER:
            if (w == 1) { g_tick++; heartsTick(); InvalidateRect(h, NULL, FALSE); }
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(w) == WA_INACTIVE) g_lastFocus = GetFocus();
            else SetFocus(g_lastFocus && IsChild(h, g_lastFocus) ? g_lastFocus : GetDlgItem(h, ID_NO));
            return 0;
        case WM_PAINT:
            bufferedPaint(h, &f, paintFrame);
            return 0;
        case WM_PRINTCLIENT: {                                      // PrintWindow / screen-share path
            RECT wr = {0};
            GetClientRect(h, &wr);
            paintFrame(reinterpret_cast<HDC>(w), wr, &f);
            return 0;
        }
        case WM_CTLCOLORSTATIC:                    // read-only edits report as static
            if (reinterpret_cast<HWND>(l) == g_presents)
            {
                SetBkColor(reinterpret_cast<HDC>(w), RGB(255, 255, 255));
                SetTextColor(reinterpret_cast<HDC>(w), RGB(0, 0, 0));
                return reinterpret_cast<LRESULT>(GetStockObject(WHITE_BRUSH));
            }
            break;
        case WM_COMMAND:
            switch (LOWORD(w))
            {
            case IDOK:
            case ID_NO:     g_choice = -1; g_done = true; return 0;
            case ID_YES:    g_choice = 1;  g_done = true; return 0;
            case ID_GEN:    generateKey(h); return 0;
            case ID_ABOUT:
                msgBox98(h, L"About",
                         L"loveletter keygen v1.0\nWin32 + GDI, no framework.\nAlgo : FNV1A/LOVE/UTF16\n\nTEAM LOVELETTER All Stars <3");
                return 0;
            case IDCANCEL:
            case ID_EXIT:   PostMessageW(h, WM_CLOSE, 0, 0); return 0;
            }
            break;
        case WM_CLOSE:
            if (g_choice == 0) g_choice = 1;      // dismissed = she stays quiet
            g_done = true;
            DestroyWindow(h);
            return 0;
        case WM_DESTROY:
            KillTimer(h, 1);
            g_main = NULL;
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(h, m, w, l);
    }

    // ---- lifecycle ----------------------------------------------------------------
    static bool initResources()
    {
        g_font = mkFont(11, FW_NORMAL);
        g_bold = mkFont(11, FW_BOLD);
        g_big  = mkFont(13, FW_BOLD);
        if (!g_font || !g_bold || !g_big) return false;
        g_bg = loadGirl();
        heartSpritesInit();
        return true;                               // a missing picture degrades to a gradient, not a failure
    }

    static void freeResources()
    {
        if (g_layer) DeleteObject(g_layer);
        if (g_bg)    DeleteObject(g_bg);
        if (g_font)  DeleteObject(g_font);
        if (g_bold)  DeleteObject(g_bold);
        if (g_big)   DeleteObject(g_big);
        heartSpritesFree();
        g_layer = g_bg = NULL;
        g_font = g_bold = g_big = NULL;
    }

    static void registerClasses(HINSTANCE inst)
    {
        WNDCLASSW wc = {0};
        wc.hInstance = inst;
        wc.hCursor = LoadCursorW(NULL, reinterpret_cast<LPCWSTR>(IDC_ARROW));
        wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(kIdIcon));
        if (!wc.hIcon) wc.hIcon = LoadIconW(NULL, reinterpret_cast<LPCWSTR>(IDI_APPLICATION));

        wc.lpfnWndProc = mainProc;
        wc.lpszClassName = L"LoveLetterKeygen";
        RegisterClassW(&wc);
        wc.lpfnWndProc = msgProc;
        wc.lpszClassName = L"LoveLetterMsg98";
        RegisterClassW(&wc);
    }

    // one frame into a 32-bit BMP; no window, no child controls
    static bool previewImpl(const wchar_t* path)
    {
        g_inst = GetModuleHandleW(NULL);
        const HRESULT hrCo = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        if (!initResources()) return false;
        layoutInit(WIN_W, WIN_H);
        heartsInit();
        g_tick = 37;                                              // a frame with hearts and bobbed text
        for (int i = 0; i < 37; i++) heartsTick();

        BITMAPINFO bi = {0};
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = WIN_W;
        bi.bmiHeader.biHeight = -WIN_H;                           // top-down, in memory and in the file
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        HDC sc = GetDC(NULL);
        void* bits = NULL;
        HBITMAP bmp = CreateDIBSection(sc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        HDC dc = CreateCompatibleDC(sc);
        ReleaseDC(NULL, sc);
        HGDIOBJ o = SelectObject(dc, bmp);
        Frame98 f = { TRUE, FALSE, FALSE };
        paintFrame(dc, { 0, 0, WIN_W, WIN_H }, &f);
        SelectObject(dc, o);
        DeleteDC(dc);

        BITMAPFILEHEADER fh = {0};
        fh.bfType = 0x4D42;
        fh.bfOffBits = sizeof fh + sizeof(BITMAPINFOHEADER);
        fh.bfSize = fh.bfOffBits + static_cast<DWORD>(WIN_W * WIN_H * 4);
        FILE* fp = NULL;
        _wfopen_s(&fp, path, L"wb");
        bool ok = false;
        if (fp)
        {
            ok = fwrite(&fh, sizeof fh, 1, fp) == 1 && fwrite(&bi.bmiHeader, sizeof(BITMAPINFOHEADER), 1, fp) == 1 &&
                 fwrite(bits, static_cast<size_t>(WIN_W * WIN_H * 4), 1, fp) == 1;
            fclose(fp);
        }
        DeleteObject(bmp);
        freeResources();
        if (SUCCEEDED(hrCo)) CoUninitialize();
        return ok;
    }

    static bool askImpl()
    {
        g_inst = GetModuleHandleW(NULL);
        g_seed = GetTickCount() | 1;
        g_choice = 0;
        g_done = false;
        g_tick = 0;
        g_lastFocus = NULL;
        const HRESULT hrCo = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

        bool ok = initResources();
        if (ok) registerClasses(g_inst);

        int result = 0;
        if (ok)
        {
            // fixed 480x360 window, centred - the size a 98-era keygen shipped at
            const int x = (GetSystemMetrics(SM_CXSCREEN) - WIN_W) / 2;
            const int y = (GetSystemMetrics(SM_CYSCREEN) - WIN_H) / 2;
            g_main = CreateWindowExW(0, L"LoveLetterKeygen", kAppTitle,
                                     WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
                                     x, y, WIN_W, WIN_H, NULL, NULL, g_inst, NULL);
            if (g_main)
            {
                ShowWindow(g_main, SW_SHOW);
                UpdateWindow(g_main);
                MSG msg = {0};
                while (!g_done && GetMessageW(&msg, NULL, 0, 0) > 0)
                {
                    if (!IsDialogMessageW(g_main, &msg)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
                }
                if (g_main) DestroyWindow(g_main);
            }
            result = g_choice;
        }

        freeResources();
        if (SUCCEEDED(hrCo)) CoUninitialize();
        g_main = NULL;
        g_presents = NULL;
        g_layer = NULL;
        return result == -1;
    }
}

namespace kg
{
    bool ask() { return askImpl(); }
    bool renderPreview(const wchar_t* bmpPath) { return previewImpl(bmpPath); }
}
