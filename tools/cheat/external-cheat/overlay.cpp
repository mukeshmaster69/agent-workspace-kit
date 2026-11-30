// overlay.cpp - transparent, click-through D3D11 overlay.
//
// Only compiled in an OVERLAY build (build-overlay.bat). The window is a
// layered topmost popup with a black colour key: black pixels are invisible and
// mouse-transparent, everything ImGui draws is visible.
//
// ImGui is optional. If the vendored headers are on the include path the
// overlay renders a status window; otherwise it still creates a real D3D11
// swapchain and presents a transparent frame, and imgui_available() is false so
// the cheat can log that fact instead of pretending.
#ifdef OVERLAY

#include "overlay.h"

#include <d3d11.h>
#include <dxgi.h>

#include <cstdarg>
#include <cstdio>
#include <string>
#include <vector>

#if defined(__has_include)
#if __has_include("imgui.h") && __has_include("imgui_impl_win32.h") && \
    __has_include("imgui_impl_dx11.h")
#define ABL_HAVE_IMGUI 1
#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"
#endif
#endif

namespace overlay {
namespace {

constexpr wchar_t kWindowClass[] = L"AblExternalOverlay";
constexpr DWORD kWindowStyle = WS_POPUP;
constexpr DWORD kWindowExStyle = WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED |
                                 WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;

HWND g_window = nullptr;
ID3D11Device* g_device = nullptr;
ID3D11DeviceContext* g_context = nullptr;
IDXGISwapChain* g_swap = nullptr;
ID3D11RenderTargetView* g_target = nullptr;

std::vector<std::string> g_lines;
bool g_imgui_ready = false;
bool g_frame_open = false;
bool g_quit = false;

void release_target()
{
    if (g_target != nullptr) {
        g_target->Release();
        g_target = nullptr;
    }
}

bool create_target()
{
    ID3D11Texture2D* backbuffer = nullptr;
    if (FAILED(g_swap->GetBuffer(0, __uuidof(ID3D11Texture2D),
                                 reinterpret_cast<void**>(&backbuffer)))) {
        return false;
    }
    const HRESULT hr = g_device->CreateRenderTargetView(backbuffer, nullptr, &g_target);
    backbuffer->Release();
    return SUCCEEDED(hr);
}

bool create_device(HWND window)
{
    DXGI_SWAP_CHAIN_DESC desc{};
    desc.BufferCount = 2;
    desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.BufferDesc.RefreshRate.Numerator = 60;
    desc.BufferDesc.RefreshRate.Denominator = 1;
    desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    desc.OutputWindow = window;
    desc.SampleDesc.Count = 1;
    desc.Windowed = TRUE;
    desc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD; // bitblt model: colour key works

    const D3D_FEATURE_LEVEL wanted[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    D3D_FEATURE_LEVEL obtained = D3D_FEATURE_LEVEL_10_0;

    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
                                               wanted, 2, D3D11_SDK_VERSION, &desc, &g_swap,
                                               &g_device, &obtained, &g_context);
    if (FAILED(hr)) {
        // Fall back to the software rasteriser; a slow overlay beats no overlay.
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, wanted, 2,
                                           D3D11_SDK_VERSION, &desc, &g_swap, &g_device,
                                           &obtained, &g_context);
    }
    if (FAILED(hr)) {
        return false;
    }
    return create_target();
}

LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
#ifdef ABL_HAVE_IMGUI
    if (g_imgui_ready && ImGui_ImplWin32_WndProcHandler(window, message, wparam, lparam)) {
        return 1;
    }
#endif

    switch (message) {
    case WM_SIZE:
        if (g_device != nullptr && g_swap != nullptr && wparam != SIZE_MINIMIZED) {
            release_target();
            if (SUCCEEDED(g_swap->ResizeBuffers(0, LOWORD(lparam), HIWORD(lparam),
                                                DXGI_FORMAT_UNKNOWN, 0))) {
                create_target();
            }
        }
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    case WM_CLOSE:
        g_quit = true;
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(window, message, wparam, lparam);
    }
}

} // namespace

bool init(HINSTANCE instance, const wchar_t* title)
{
    if (g_window != nullptr) {
        return true;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = window_proc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512)); // IDC_ARROW
    wc.lpszClassName = kWindowClass;
    if (RegisterClassExW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        return false;
    }

    const int x = GetSystemMetrics(SM_XVIRTUALSCREEN);
    const int y = GetSystemMetrics(SM_YVIRTUALSCREEN);
    const int width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    const int height = GetSystemMetrics(SM_CYVIRTUALSCREEN);

    g_window = CreateWindowExW(kWindowExStyle, kWindowClass, title ? title : L"overlay",
                               kWindowStyle, x, y, width, height, nullptr, nullptr, instance,
                               nullptr);
    if (g_window == nullptr) {
        return false;
    }

    // Black is the transparency key: D3D clear colour and unused pixels.
    SetLayeredWindowAttributes(g_window, RGB(0, 0, 0), 0, LWA_COLORKEY);
    ShowWindow(g_window, SW_SHOWNOACTIVATE);
    SetWindowPos(g_window, HWND_TOPMOST, x, y, width, height, SWP_NOACTIVATE | SWP_SHOWWINDOW);

    if (!create_device(g_window)) {
        DestroyWindow(g_window);
        g_window = nullptr;
        return false;
    }

#ifdef ABL_HAVE_IMGUI
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr; // no imgui.ini next to the exe
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    if (ImGui_ImplWin32_Init(g_window) && ImGui_ImplDX11_Init(g_device, g_context)) {
        g_imgui_ready = true;
    }
#endif

    return true;
}

bool pump()
{
    MSG message{};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
        if (message.message == WM_QUIT) {
            g_quit = true;
            return false;
        }
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return !g_quit;
}

bool imgui_available()
{
    return g_imgui_ready;
}

void begin()
{
    g_lines.clear();
    g_frame_open = true;
#ifdef ABL_HAVE_IMGUI
    if (g_imgui_ready) {
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();
    }
#endif
}

void text(const char* format, ...)
{
    char buffer[1024];
    va_list args;
    va_start(args, format);
    const int written = std::vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);

    if (written <= 0) {
        return;
    }
    if (static_cast<std::size_t>(written) < sizeof(buffer)) {
        g_lines.emplace_back(buffer, static_cast<std::size_t>(written));
    } else {
        // Truncated on purpose: the overlay is a status readout, not a log.
        g_lines.emplace_back(buffer, sizeof(buffer) - 1);
    }
}

void end()
{
    if (!g_frame_open || g_device == nullptr || g_swap == nullptr || g_target == nullptr) {
        g_frame_open = false;
        return;
    }

    const float clear[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    g_context->OMSetRenderTargets(1, &g_target, nullptr);
    g_context->ClearRenderTargetView(g_target, clear);

#ifdef ABL_HAVE_IMGUI
    if (g_imgui_ready) {
        ImGui::SetNextWindowPos(ImVec2(20.0f, 20.0f), ImGuiCond_FirstUseEver);
        ImGui::SetNextWindowSize(ImVec2(460.0f, 0.0f), ImGuiCond_FirstUseEver);
        ImGui::SetNextWindowBgAlpha(0.75f);
        const ImGuiWindowFlags flags = ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoSavedSettings;
        if (ImGui::Begin("external-cheat", nullptr, flags)) {
            for (const std::string& line : g_lines) {
                ImGui::TextUnformatted(line.c_str());
            }
        }
        ImGui::End();

        ImGui::Render();
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    }
#endif

    g_swap->Present(1, 0);
    g_frame_open = false;
}

void shutdown()
{
#ifdef ABL_HAVE_IMGUI
    if (g_imgui_ready) {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
        g_imgui_ready = false;
    }
#endif

    release_target();
    if (g_swap != nullptr) {
        g_swap->Release();
        g_swap = nullptr;
    }
    if (g_context != nullptr) {
        g_context->Release();
        g_context = nullptr;
    }
    if (g_device != nullptr) {
        g_device->Release();
        g_device = nullptr;
    }
    if (g_window != nullptr) {
        DestroyWindow(g_window);
        g_window = nullptr;
    }
    UnregisterClassW(kWindowClass, GetModuleHandleW(nullptr));
    g_lines.clear();
}

HWND hwnd()
{
    return g_window;
}

} // namespace overlay

#endif // OVERLAY
