// WindowsUpdateComplianceScanner.cpp - Scanner de conformite Windows Update
// (c) 2025 Ayi NEDJIMI Consultants - Tous droits reserves
// Liste updates installees, patches manquantes, redemarrages en attente, politique WSUS

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_DCOM

#include <windows.h>
#include <commctrl.h>
#include <wuapi.h>
#include <wuerror.h>
#include <comdef.h>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <thread>
#include <mutex>
#include <memory>
#include <chrono>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "wuguid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

// ======================== RAII AutoHandle ========================
class AutoHandle {
    HANDLE h;
public:
    explicit AutoHandle(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~AutoHandle() { if (h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h); }
    operator HANDLE() const { return h; }
    HANDLE* operator&() { return &h; }
    AutoHandle(const AutoHandle&) = delete;
    AutoHandle& operator=(const AutoHandle&) = delete;
};

// ======================== Globals ========================
HWND g_hMainWnd = NULL;
HWND g_hListView = NULL;
HWND g_hStatusBar = NULL;
HWND g_hBtnScan = NULL;
HWND g_hBtnCheckCompliance = NULL;
HWND g_hBtnExport = NULL;
HWND g_hProgressBar = NULL;

std::mutex g_logMutex;
std::wstring g_logFilePath;
bool g_scanning = false;

struct UpdateInfo {
    std::wstring kb;
    std::wstring title;
    std::wstring dateInstalled;
    std::wstring status;
    std::wstring rebootRequired;
    std::wstring notes;
};

std::vector<UpdateInfo> g_updates;

// ======================== Logging ========================
void InitLog() {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    g_logFilePath = std::wstring(tempPath) + L"WinTools_WindowsUpdateComplianceScanner_log.txt";

    std::lock_guard<std::mutex> lock(g_logMutex);
    std::wofstream log(g_logFilePath, std::ios::app);
    log << L"\n========== WindowsUpdateComplianceScanner - " << std::chrono::system_clock::now().time_since_epoch().count() << L" ==========\n";
}

void Log(const std::wstring& msg) {
    std::lock_guard<std::mutex> lock(g_logMutex);
    std::wofstream log(g_logFilePath, std::ios::app);
    log << msg << L"\n";
}

// ======================== Utilities ========================
std::wstring GetCurrentTimeStamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[64];
    swprintf_s(buf, L"%04d-%02d-%02d %02d:%02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

void SetStatus(const std::wstring& msg) {
    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)msg.c_str());
    }
    Log(msg);
}

void ShowProgress(bool show) {
    if (g_hProgressBar) {
        ShowWindow(g_hProgressBar, show ? SW_SHOW : SW_HIDE);
        if (show) {
            SendMessageW(g_hProgressBar, PBM_SETMARQUEE, TRUE, 0);
        }
    }
}

void EnableButtons(bool enable) {
    EnableWindow(g_hBtnScan, enable);
    EnableWindow(g_hBtnCheckCompliance, enable);
    EnableWindow(g_hBtnExport, enable);
}

// ======================== Reboot Detection ========================
bool IsPendingReboot() {
    bool pending = false;
    HKEY hKey;

    // Check PendingFileRenameOperations
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD type, size = 0;
        if (RegQueryValueExW(hKey, L"PendingFileRenameOperations", NULL, &type, NULL, &size) == ERROR_SUCCESS && size > 0) {
            pending = true;
        }
        RegCloseKey(hKey);
    }

    // Check Windows Update pending reboot
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        pending = true;
        RegCloseKey(hKey);
    }

    // Check Component Based Servicing pending
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        pending = true;
        RegCloseKey(hKey);
    }

    return pending;
}

// ======================== WSUS Policy Detection ========================
std::wstring GetWSUSPolicy() {
    std::wstring policy;
    HKEY hKey;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        wchar_t buffer[512];
        DWORD size = sizeof(buffer);
        DWORD type;

        if (RegQueryValueExW(hKey, L"WUServer", NULL, &type, (LPBYTE)buffer, &size) == ERROR_SUCCESS) {
            policy += L"WSUS: " + std::wstring(buffer) + L"; ";
        }

        DWORD auOptions = 0;
        size = sizeof(auOptions);
        if (RegQueryValueExW(hKey, L"AUOptions", NULL, &type, (LPBYTE)&auOptions, &size) == ERROR_SUCCESS) {
            policy += L"AUOptions: " + std::to_wstring(auOptions);
        }

        RegCloseKey(hKey);
    } else {
        policy = L"Pas de politique WSUS configuree";
    }

    return policy;
}

// ======================== WMI Query for Installed Updates ========================
void QueryInstalledUpdatesWMI() {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        Log(L"Echec CoInitialize: " + std::to_wstring(hr));
        return;
    }

    hr = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IWbemLocator* pLoc = NULL;
    hr = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID*)&pLoc);
    if (FAILED(hr)) {
        Log(L"Echec creation WbemLocator: " + std::to_wstring(hr));
        CoUninitialize();
        return;
    }

    IWbemServices* pSvc = NULL;
    hr = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL, 0, NULL, 0, 0, &pSvc);
    if (FAILED(hr)) {
        Log(L"Echec connexion WMI: " + std::to_wstring(hr));
        pLoc->Release();
        CoUninitialize();
        return;
    }

    hr = CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

    IEnumWbemClassObject* pEnumerator = NULL;
    hr = pSvc->ExecQuery(
        bstr_t("WQL"),
        bstr_t("SELECT * FROM Win32_QuickFixEngineering"),
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        NULL,
        &pEnumerator
    );

    if (FAILED(hr)) {
        Log(L"Echec requete WMI: " + std::to_wstring(hr));
        pSvc->Release();
        pLoc->Release();
        CoUninitialize();
        return;
    }

    IWbemClassObject* pclsObj = NULL;
    ULONG uReturn = 0;

    while (pEnumerator) {
        hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
        if (uReturn == 0) break;

        UpdateInfo info;
        info.status = L"Installe";

        VARIANT vtProp;

        // HotFixID (KB number)
        hr = pclsObj->Get(L"HotFixID", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
            info.kb = vtProp.bstrVal;
        }
        VariantClear(&vtProp);

        // Description
        hr = pclsObj->Get(L"Description", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
            info.title = vtProp.bstrVal;
        }
        VariantClear(&vtProp);

        // InstalledOn
        hr = pclsObj->Get(L"InstalledOn", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR) {
            info.dateInstalled = vtProp.bstrVal;
        }
        VariantClear(&vtProp);

        g_updates.push_back(info);

        pclsObj->Release();
    }

    pEnumerator->Release();
    pSvc->Release();
    pLoc->Release();
    CoUninitialize();
}

// ======================== Windows Update API for Missing Updates ========================
void QueryMissingUpdates() {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        Log(L"Echec CoInitialize pour WUA: " + std::to_wstring(hr));
        return;
    }

    hr = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

    IUpdateSession* pSession = NULL;
    hr = CoCreateInstance(CLSID_UpdateSession, NULL, CLSCTX_INPROC_SERVER, IID_IUpdateSession, (LPVOID*)&pSession);
    if (FAILED(hr)) {
        Log(L"Echec creation UpdateSession: " + std::to_wstring(hr));
        CoUninitialize();
        return;
    }

    IUpdateSearcher* pSearcher = NULL;
    hr = pSession->CreateUpdateSearcher(&pSearcher);
    if (FAILED(hr)) {
        Log(L"Echec creation UpdateSearcher: " + std::to_wstring(hr));
        pSession->Release();
        CoUninitialize();
        return;
    }

    SetStatus(L"Recherche des mises a jour manquantes (peut prendre plusieurs minutes)...");

    ISearchResult* pResult = NULL;
    BSTR criteria = SysAllocString(L"IsInstalled=0 and Type='Software' and IsHidden=0");
    hr = pSearcher->Search(criteria, &pResult);
    SysFreeString(criteria);

    if (FAILED(hr)) {
        Log(L"Echec recherche updates: " + std::to_wstring(hr));
        pSearcher->Release();
        pSession->Release();
        CoUninitialize();
        return;
    }

    IUpdateCollection* pUpdates = NULL;
    hr = pResult->get_Updates(&pUpdates);
    if (SUCCEEDED(hr)) {
        LONG updateCount = 0;
        pUpdates->get_Count(&updateCount);

        for (LONG i = 0; i < updateCount; i++) {
            IUpdate* pUpdate = NULL;
            hr = pUpdates->get_Item(i, &pUpdate);
            if (SUCCEEDED(hr)) {
                UpdateInfo info;
                info.status = L"Manquante";
                info.rebootRequired = L"Non";

                BSTR title = NULL;
                pUpdate->get_Title(&title);
                if (title) {
                    info.title = title;
                    SysFreeString(title);
                }

                // Try to extract KB number from title
                std::wstring titleStr = info.title;
                size_t kbPos = titleStr.find(L"KB");
                if (kbPos != std::wstring::npos) {
                    size_t endPos = titleStr.find_first_not_of(L"0123456789", kbPos + 2);
                    if (endPos == std::wstring::npos) endPos = titleStr.length();
                    info.kb = titleStr.substr(kbPos, endPos - kbPos);
                } else {
                    info.kb = L"N/A";
                }

                IInstallationBehavior* pBehavior = NULL;
                pUpdate->get_InstallationBehavior(&pBehavior);
                if (pBehavior) {
                    InstallationRebootBehavior rebootBehavior;
                    pBehavior->get_RebootBehavior(&rebootBehavior);
                    if (rebootBehavior == irbAlwaysRequiresReboot) {
                        info.rebootRequired = L"Oui";
                    }
                    pBehavior->Release();
                }

                g_updates.push_back(info);

                pUpdate->Release();
            }

            if (i % 10 == 0) {
                SetStatus(L"Analyse: " + std::to_wstring(i) + L"/" + std::to_wstring(updateCount) + L" updates...");
            }
        }

        pUpdates->Release();
    }

    pResult->Release();
    pSearcher->Release();
    pSession->Release();
    CoUninitialize();
}

// ======================== ListView Management ========================
void InitListView() {
    ListView_DeleteAllItems(g_hListView);

    // Remove old columns
    while (ListView_DeleteColumn(g_hListView, 0));

    // Add columns
    LVCOLUMNW lvc = { 0 };
    lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
    lvc.fmt = LVCFMT_LEFT;

    lvc.cx = 100; lvc.pszText = const_cast<LPWSTR>(L"KB");
    ListView_InsertColumn(g_hListView, 0, &lvc);

    lvc.cx = 350; lvc.pszText = const_cast<LPWSTR>(L"Titre");
    ListView_InsertColumn(g_hListView, 1, &lvc);

    lvc.cx = 100; lvc.pszText = const_cast<LPWSTR>(L"Date Install");
    ListView_InsertColumn(g_hListView, 2, &lvc);

    lvc.cx = 100; lvc.pszText = const_cast<LPWSTR>(L"Statut");
    ListView_InsertColumn(g_hListView, 3, &lvc);

    lvc.cx = 100; lvc.pszText = const_cast<LPWSTR>(L"Redemarrage");
    ListView_InsertColumn(g_hListView, 4, &lvc);

    lvc.cx = 200; lvc.pszText = const_cast<LPWSTR>(L"Notes");
    ListView_InsertColumn(g_hListView, 5, &lvc);
}

void UpdateListView() {
    ListView_DeleteAllItems(g_hListView);

    int idx = 0;
    for (const auto& upd : g_updates) {
        LVITEMW lvi = { 0 };
        lvi.mask = LVIF_TEXT;
        lvi.iItem = idx;

        lvi.iSubItem = 0;
        lvi.pszText = const_cast<LPWSTR>(upd.kb.c_str());
        ListView_InsertItem(g_hListView, &lvi);

        ListView_SetItemText(g_hListView, idx, 1, const_cast<LPWSTR>(upd.title.c_str()));
        ListView_SetItemText(g_hListView, idx, 2, const_cast<LPWSTR>(upd.dateInstalled.c_str()));
        ListView_SetItemText(g_hListView, idx, 3, const_cast<LPWSTR>(upd.status.c_str()));
        ListView_SetItemText(g_hListView, idx, 4, const_cast<LPWSTR>(upd.rebootRequired.c_str()));
        ListView_SetItemText(g_hListView, idx, 5, const_cast<LPWSTR>(upd.notes.c_str()));

        idx++;
    }
}

// ======================== Scanning Operations ========================
void PerformUpdateScan() {
    g_scanning = true;
    EnableButtons(false);
    ShowProgress(true);
    SetStatus(L"Scan des mises a jour installees...");

    g_updates.clear();

    // Query installed updates via WMI
    QueryInstalledUpdatesWMI();

    UpdateListView();

    ShowProgress(false);
    EnableButtons(true);
    SetStatus(L"Scan termine - " + std::to_wstring(g_updates.size()) + L" mises a jour installees");
    g_scanning = false;
}

void PerformComplianceCheck() {
    g_scanning = true;
    EnableButtons(false);
    ShowProgress(true);
    SetStatus(L"Verification de la conformite...");

    g_updates.clear();

    // Check installed updates first
    QueryInstalledUpdatesWMI();

    // Check missing updates
    QueryMissingUpdates();

    // Check pending reboot
    bool pendingReboot = IsPendingReboot();
    if (pendingReboot) {
        UpdateInfo rebootInfo;
        rebootInfo.kb = L"SYSTEM";
        rebootInfo.title = L"Redemarrage en attente";
        rebootInfo.status = L"Action requise";
        rebootInfo.rebootRequired = L"Oui";
        rebootInfo.notes = L"Un redemarrage est necessaire pour finaliser les installations";
        g_updates.insert(g_updates.begin(), rebootInfo);
    }

    // Check WSUS policy
    std::wstring wsusPolicy = GetWSUSPolicy();
    UpdateInfo policyInfo;
    policyInfo.kb = L"POLICY";
    policyInfo.title = L"Politique Windows Update";
    policyInfo.status = L"Info";
    policyInfo.notes = wsusPolicy;
    g_updates.insert(g_updates.begin(), policyInfo);

    UpdateListView();

    ShowProgress(false);
    EnableButtons(true);

    int missingCount = 0;
    for (const auto& upd : g_updates) {
        if (upd.status == L"Manquante") missingCount++;
    }

    std::wstring msg = L"Conformite: " + std::to_wstring(g_updates.size()) + L" elements analyses, " +
        std::to_wstring(missingCount) + L" mises a jour manquantes";
    SetStatus(msg);

    g_scanning = false;
}

// ======================== Export CSV ========================
void ExportToCSV() {
    wchar_t filename[MAX_PATH] = L"WindowsUpdate_Compliance_Report.csv";

    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWnd;
    ofn.lpstrFilter = L"Fichiers CSV (*.csv)\0*.csv\0Tous les fichiers (*.*)\0*.*\0";
    ofn.lpstrFile = filename;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;
    ofn.lpstrDefExt = L"csv";

    if (!GetSaveFileNameW(&ofn)) return;

    std::wofstream csv(filename, std::ios::binary);
    if (!csv) {
        MessageBoxW(g_hMainWnd, L"Impossible de creer le fichier CSV", L"Erreur", MB_ICONERROR);
        return;
    }

    // UTF-8 BOM
    unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    csv.write(reinterpret_cast<wchar_t*>(bom), sizeof(bom) / sizeof(wchar_t));

    csv << L"KB,Titre,Date Install,Statut,Redemarrage,Notes\n";

    for (const auto& upd : g_updates) {
        csv << L"\"" << upd.kb << L"\",";
        csv << L"\"" << upd.title << L"\",";
        csv << L"\"" << upd.dateInstalled << L"\",";
        csv << L"\"" << upd.status << L"\",";
        csv << L"\"" << upd.rebootRequired << L"\",";
        csv << L"\"" << upd.notes << L"\"\n";
    }

    csv.close();

    std::wstring msg = L"Rapport exporte vers:\n" + std::wstring(filename);
    MessageBoxW(g_hMainWnd, msg.c_str(), L"Export reussi", MB_ICONINFORMATION);
    SetStatus(L"Export CSV termine");
}

// ======================== Window Procedure ========================
LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            InitLog();

            // ListView
            g_hListView = CreateWindowExW(
                0, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL,
                10, 10, 1160, 450,
                hwnd, (HMENU)1, GetModuleHandle(NULL), NULL
            );
            ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
            InitListView();

            // Buttons
            g_hBtnScan = CreateWindowExW(
                0, L"BUTTON", L"Scanner Updates",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                10, 470, 150, 30,
                hwnd, (HMENU)2, GetModuleHandle(NULL), NULL
            );

            g_hBtnCheckCompliance = CreateWindowExW(
                0, L"BUTTON", L"Verifier Conformite",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                170, 470, 180, 30,
                hwnd, (HMENU)3, GetModuleHandle(NULL), NULL
            );

            g_hBtnExport = CreateWindowExW(
                0, L"BUTTON", L"Exporter CSV",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                360, 470, 150, 30,
                hwnd, (HMENU)4, GetModuleHandle(NULL), NULL
            );

            // Progress bar
            g_hProgressBar = CreateWindowExW(
                0, PROGRESS_CLASSW, NULL,
                WS_CHILD | PBS_MARQUEE,
                520, 475, 250, 20,
                hwnd, (HMENU)5, GetModuleHandle(NULL), NULL
            );

            // Status bar
            g_hStatusBar = CreateWindowExW(
                0, STATUSCLASSNAMEW, NULL,
                WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                0, 0, 0, 0,
                hwnd, (HMENU)6, GetModuleHandle(NULL), NULL
            );

            SetStatus(L"Pret - Windows Update Compliance Scanner (c) Ayi NEDJIMI Consultants");
            break;
        }

        case WM_COMMAND: {
            int wmId = LOWORD(wParam);
            switch (wmId) {
                case 2: // Scanner
                    std::thread(PerformUpdateScan).detach();
                    break;

                case 3: // Check Compliance
                    std::thread(PerformComplianceCheck).detach();
                    break;

                case 4: // Export
                    ExportToCSV();
                    break;
            }
            break;
        }

        case WM_SIZE: {
            RECT rc;
            GetClientRect(hwnd, &rc);

            SetWindowPos(g_hListView, NULL, 10, 10, rc.right - 20, rc.bottom - 100, SWP_NOZORDER);
            SetWindowPos(g_hBtnScan, NULL, 10, rc.bottom - 80, 150, 30, SWP_NOZORDER);
            SetWindowPos(g_hBtnCheckCompliance, NULL, 170, rc.bottom - 80, 180, 30, SWP_NOZORDER);
            SetWindowPos(g_hBtnExport, NULL, 360, rc.bottom - 80, 150, 30, SWP_NOZORDER);
            SetWindowPos(g_hProgressBar, NULL, 520, rc.bottom - 75, 250, 20, SWP_NOZORDER);

            SendMessageW(g_hStatusBar, WM_SIZE, 0, 0);
            break;
        }

        case WM_DESTROY:
            PostQuitMessage(0);
            break;

        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    return 0;
}

// ======================== Main ========================
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialize Common Controls
    INITCOMMONCONTROLSEX icex;
    icex.dwSize = sizeof(icex);
    icex.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&icex);

    // Register window class
    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"WindowsUpdateComplianceScannerClass";
    wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);

    RegisterClassExW(&wc);

    // Create window
    g_hMainWnd = CreateWindowExW(
        0,
        L"WindowsUpdateComplianceScannerClass",
        L"Windows Update Compliance Scanner - (c) Ayi NEDJIMI Consultants",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1200, 600,
        NULL, NULL, hInstance, NULL
    );

    if (!g_hMainWnd) return 1;

    ShowWindow(g_hMainWnd, nCmdShow);
    UpdateWindow(g_hMainWnd);

    // Message loop
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
