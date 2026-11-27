// Moth Defender AMSI provider.
//
// Windows hands script content (PowerShell, VBScript/JScript, Office VBA, .NET in-memory
// assemblies...) to registered AMSI providers right before it executes, AFTER de-obfuscation.
// This provider forwards that content to the Moth Defender service, which runs the Moth rules
// on it and answers allow/block.
//
// FAIL-OPEN BY DESIGN: if the service is not running, does not answer within the timeout, or
// anything at all goes wrong, the content is ALLOWED. The provider must never break legitimate
// scripts (false-positive policy), and it must never hang the host process.
//
// Protocol (see src/core/ipc.js): u32 LE total | u16 LE appName length | appName UTF-8 | content
// -> 1 byte reply (1 = block). The port is read from %ProgramData%\MothDefender\amsi.port.
//
// The AMSI interfaces are declared here (they are documented and stable), so the DLL builds with
// MSVC or MinGW without the Windows SDK's amsi.h.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <string>
#include <vector>
#include <algorithm>
#include <new>
#include <cstdlib>
#include <cstring>

// ---------------------------------------------------------------------------- AMSI declarations
typedef enum { AMSI_RESULT_CLEAN = 0, AMSI_RESULT_NOT_DETECTED = 1, AMSI_RESULT_DETECTED = 32768 } MOTH_AMSI_RESULT;
typedef enum {
  AMSI_ATTRIBUTE_APP_NAME = 0, AMSI_ATTRIBUTE_CONTENT_NAME = 1, AMSI_ATTRIBUTE_CONTENT_SIZE = 2,
  AMSI_ATTRIBUTE_CONTENT_ADDRESS = 3, AMSI_ATTRIBUTE_SESSION = 4
} MOTH_AMSI_ATTRIBUTE;

// {3e47f2e5-81d4-4d3b-897f-545096770373}
static const IID IID_IAmsiStream_ = { 0x3e47f2e5, 0x81d4, 0x4d3b, { 0x89, 0x7f, 0x54, 0x50, 0x96, 0x77, 0x03, 0x73 } };
// {b2cabfe3-fe04-42b1-a5df-08d483d4d125}
static const IID IID_IAntimalwareProvider_ = { 0xb2cabfe3, 0xfe04, 0x42b1, { 0xa5, 0xdf, 0x08, 0xd4, 0x83, 0xd4, 0xd1, 0x25 } };
// Moth Defender provider CLSID {b12dabd2-7d97-4ac1-9e29-a4d0c72f5b7a}
static const CLSID CLSID_MothAmsi = { 0xb12dabd2, 0x7d97, 0x4ac1, { 0x9e, 0x29, 0xa4, 0xd0, 0xc7, 0x2f, 0x5b, 0x7a } };
static const wchar_t* CLSID_STR = L"{b12dabd2-7d97-4ac1-9e29-a4d0c72f5b7a}";

struct IAmsiStream_ : public IUnknown {
  virtual HRESULT STDMETHODCALLTYPE GetAttribute(int attribute, ULONG dataSize, unsigned char* data, ULONG* retData) = 0;
  virtual HRESULT STDMETHODCALLTYPE Read(ULONGLONG position, ULONG size, unsigned char* buffer, ULONG* readSize) = 0;
};
struct IAntimalwareProvider_ : public IUnknown {
  virtual HRESULT STDMETHODCALLTYPE Scan(IAmsiStream_* stream, int* result) = 0;
  virtual void STDMETHODCALLTYPE CloseSession(ULONGLONG session) = 0;
  virtual HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* displayName) = 0;
};

// ---------------------------------------------------------------------------- globals
static HMODULE g_module = nullptr;
static volatile LONG g_objects = 0;
static volatile LONG g_locks = 0;
static INIT_ONCE g_wsaOnce = INIT_ONCE_STATIC_INIT;
static const DWORD TIMEOUT_MS = 2000;
static const ULONGLONG MAX_CONTENT = 16ull * 1024 * 1024;

static BOOL CALLBACK InitWsa(PINIT_ONCE, PVOID, PVOID*) { WSADATA d; return WSAStartup(MAKEWORD(2, 2), &d) == 0; }

static int ReadServicePort() {
  wchar_t pd[MAX_PATH];
  DWORD n = GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH);
  std::wstring file = (n && n < MAX_PATH) ? std::wstring(pd) : std::wstring(L"C:\\ProgramData");
  file += L"\\MothDefender\\amsi.port";
  HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
  if (h == INVALID_HANDLE_VALUE) return 0;
  char buf[16] = { 0 };
  DWORD got = 0;
  ReadFile(h, buf, sizeof(buf) - 1, &got, nullptr);
  CloseHandle(h);
  int port = atoi(buf);
  return (port > 0 && port < 65536) ? port : 0;
}

// Returns true only when the service explicitly answered "block".
static bool AskService(const std::string& appName, const unsigned char* data, size_t size) {
  if (!data || size == 0 || size > MAX_CONTENT) return false;
  if (!InitOnceExecuteOnce(&g_wsaOnce, InitWsa, nullptr, nullptr)) return false;
  int port = ReadServicePort();
  if (!port) return false;

  SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) return false;
  bool block = false;
  do {
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((u_short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    connect(s, (sockaddr*)&addr, sizeof(addr));
    fd_set w; FD_ZERO(&w); FD_SET(s, &w);
    timeval tv = { 0, 500 * 1000 };
    if (select(0, nullptr, &w, nullptr, &tv) != 1) break;
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    DWORD to = TIMEOUT_MS;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&to, sizeof(to));

    unsigned short nameLen = (unsigned short)std::min(appName.size(), (size_t)1024);
    unsigned int total = 2 + nameLen + (unsigned int)size;
    std::vector<char> msg(6 + nameLen + size);
    memcpy(&msg[0], &total, 4);
    memcpy(&msg[4], &nameLen, 2);
    if (nameLen) memcpy(&msg[6], appName.data(), nameLen);
    if (size) memcpy(&msg[6 + nameLen], data, size);
    size_t sent = 0;
    while (sent < msg.size()) {
      int r = send(s, &msg[sent], (int)std::min(msg.size() - sent, (size_t)1 << 20), 0);
      if (r <= 0) break;
      sent += (size_t)r;
    }
    if (sent != msg.size()) break;
    char reply = 0;
    if (recv(s, &reply, 1, 0) == 1) block = (reply == 1);
  } while (false);
  closesocket(s);
  return block;
}

static std::string WideToUtf8(const wchar_t* w) {
  if (!w) return std::string();
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
  if (n <= 1) return std::string();
  std::string out((size_t)n - 1, '\0');
  WideCharToMultiByte(CP_UTF8, 0, w, -1, &out[0], n, nullptr, nullptr);
  return out;
}

// ---------------------------------------------------------------------------- provider
class MothProvider : public IAntimalwareProvider_ {
  LONG ref_ = 1;
 public:
  MothProvider() { InterlockedIncrement(&g_objects); }
  virtual ~MothProvider() { InterlockedDecrement(&g_objects); }

  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IAntimalwareProvider_)) { *ppv = static_cast<IAntimalwareProvider_*>(this); AddRef(); return S_OK; }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&ref_); }
  ULONG STDMETHODCALLTYPE Release() override { LONG r = InterlockedDecrement(&ref_); if (!r) delete this; return (ULONG)r; }

  HRESULT STDMETHODCALLTYPE Scan(IAmsiStream_* stream, int* result) override {
    if (!result) return E_POINTER;
    *result = AMSI_RESULT_NOT_DETECTED; // fail-open default
    if (!stream) return S_OK;
#ifdef _MSC_VER
    __try { ScanImpl(stream, result); } __except (EXCEPTION_EXECUTE_HANDLER) { *result = AMSI_RESULT_NOT_DETECTED; }
#else
    try { ScanImpl(stream, result); } catch (...) { *result = AMSI_RESULT_NOT_DETECTED; }
#endif
    return S_OK;
  }

  void ScanImpl(IAmsiStream_* stream, int* result) {
    wchar_t appName[512] = { 0 };
    ULONG got = 0;
    stream->GetAttribute(AMSI_ATTRIBUTE_APP_NAME, sizeof(appName) - sizeof(wchar_t), (unsigned char*)appName, &got);

    ULONGLONG size = 0;
    if (FAILED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(size), (unsigned char*)&size, &got)) || size == 0) return;
    if (size > MAX_CONTENT) size = MAX_CONTENT;

    unsigned char* address = nullptr;
    std::vector<unsigned char> copy;
    if (FAILED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_ADDRESS, sizeof(address), (unsigned char*)&address, &got)) || !address) {
      copy.resize((size_t)size);
      ULONG read = 0;
      if (FAILED(stream->Read(0, (ULONG)size, copy.data(), &read)) || !read) return;
      copy.resize(read);
      address = copy.data();
      size = read;
    }
    if (AskService(WideToUtf8(appName), address, (size_t)size)) *result = AMSI_RESULT_DETECTED;
  }

  void STDMETHODCALLTYPE CloseSession(ULONGLONG) override {}

  HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* displayName) override {
    if (!displayName) return E_POINTER;
    static const wchar_t name[] = L"Moth Defender";
    *displayName = (LPWSTR)CoTaskMemAlloc(sizeof(name));
    if (!*displayName) return E_OUTOFMEMORY;
    memcpy(*displayName, name, sizeof(name));
    return S_OK;
  }
};

class MothFactory : public IClassFactory {
 public:
  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) { *ppv = static_cast<IClassFactory*>(this); return S_OK; }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }
  ULONG STDMETHODCALLTYPE AddRef() override { return 2; }
  ULONG STDMETHODCALLTYPE Release() override { return 1; }
  HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
    if (outer) return CLASS_E_NOAGGREGATION;
    MothProvider* p = new (std::nothrow) MothProvider();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(riid, ppv);
    p->Release();
    return hr;
  }
  HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
    if (lock) InterlockedIncrement(&g_locks); else InterlockedDecrement(&g_locks);
    return S_OK;
  }
};
static MothFactory g_factory;

// ---------------------------------------------------------------------------- exports
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
  if (reason == DLL_PROCESS_ATTACH) { g_module = module; DisableThreadLibraryCalls(module); }
  return TRUE;
}

STDAPI DllCanUnloadNow() { return (g_objects == 0 && g_locks == 0) ? S_OK : S_FALSE; }

STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, LPVOID* ppv) {
  if (!IsEqualCLSID(clsid, CLSID_MothAmsi)) return CLASS_E_CLASSNOTAVAILABLE;
  return g_factory.QueryInterface(riid, ppv);
}

static LONG SetKey(const std::wstring& key, const wchar_t* name, const std::wstring& value) {
  HKEY h;
  LONG r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &h, nullptr);
  if (r != ERROR_SUCCESS) return r;
  r = RegSetValueExW(h, name, 0, REG_SZ, (const BYTE*)value.c_str(), (DWORD)((value.size() + 1) * sizeof(wchar_t)));
  RegCloseKey(h);
  return r;
}

STDAPI DllRegisterServer() {
  wchar_t path[MAX_PATH];
  if (!GetModuleFileNameW(g_module, path, MAX_PATH)) return HRESULT_FROM_WIN32(GetLastError());
  std::wstring clsidKey = std::wstring(L"Software\\Classes\\CLSID\\") + CLSID_STR;
  LONG r;
  if ((r = SetKey(clsidKey, nullptr, L"Moth Defender AMSI Provider")) != ERROR_SUCCESS) return HRESULT_FROM_WIN32(r);
  if ((r = SetKey(clsidKey + L"\\InprocServer32", nullptr, path)) != ERROR_SUCCESS) return HRESULT_FROM_WIN32(r);
  if ((r = SetKey(clsidKey + L"\\InprocServer32", L"ThreadingModel", L"Both")) != ERROR_SUCCESS) return HRESULT_FROM_WIN32(r);
  if ((r = SetKey(std::wstring(L"Software\\Microsoft\\AMSI\\Providers\\") + CLSID_STR, nullptr, L"Moth Defender")) != ERROR_SUCCESS) return HRESULT_FROM_WIN32(r);
  return S_OK;
}

STDAPI DllUnregisterServer() {
  RegDeleteKeyExW(HKEY_LOCAL_MACHINE, (std::wstring(L"Software\\Microsoft\\AMSI\\Providers\\") + CLSID_STR).c_str(), KEY_WOW64_64KEY, 0);
  std::wstring clsidKey = std::wstring(L"Software\\Classes\\CLSID\\") + CLSID_STR;
  RegDeleteKeyExW(HKEY_LOCAL_MACHINE, (clsidKey + L"\\InprocServer32").c_str(), KEY_WOW64_64KEY, 0);
  RegDeleteKeyExW(HKEY_LOCAL_MACHINE, clsidKey.c_str(), KEY_WOW64_64KEY, 0);
  return S_OK;
}
