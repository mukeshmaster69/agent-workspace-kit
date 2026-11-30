// overlay.h - optional transparent click-through D3D11 overlay.
//
// The whole interface only exists in an OVERLAY build. main.cpp includes this
// header inside `#ifdef OVERLAY`, so the plain build never needs d3d11.lib,
// imgui or overlay.cpp.
#pragma once

#ifdef OVERLAY

#include <windows.h>

namespace overlay {

// Creates the layered window and the D3D11 device. Returns false when the
// device or window could not be created (the cheat keeps running headless).
bool init(HINSTANCE instance, const wchar_t* title);

// Drains the window message queue. Returns false once WM_QUIT arrives.
bool pump();

// True when the vendored ImGui headers were found at compile time.
bool imgui_available();

// Begins a frame and clears the queued text lines.
void begin();

// Queues one printf-style line for the overlay's status window.
void text(const char* format, ...);

// Draws the queued lines and presents. Safe to call when begin() was skipped.
void end();

void shutdown();

HWND hwnd();

} // namespace overlay

#endif // OVERLAY
