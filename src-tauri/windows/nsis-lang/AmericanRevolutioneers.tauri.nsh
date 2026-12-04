; American Revolutioneers — Tauri's own installer messages for language ID 1133.
;
; Tauri ships these strings per language as `<Lang>.nsh` next to installer.nsi; because
; "AmericanRevolutioneers" is not an NSIS language, the bundler has no file for it. Without this
; file the reinstall / downgrade / WebView2 dialogs would fall back to the first language
; (English) or, worse, show German. Included from the template right after Tauri's own files.

LangString addOrReinstall ${LANG_AmericanRevolutioneers} "Add/Reinstall components"
LangString alreadyInstalled ${LANG_AmericanRevolutioneers} "Already Installed"
LangString alreadyInstalledLong ${LANG_AmericanRevolutioneers} "${PRODUCTNAME} ${VERSION} is already installed. Select the operation you want to perform and click Proceed to continue."
LangString appRunning ${LANG_AmericanRevolutioneers} "${PRODUCTNAME} is running! Pray close it first, then try again."
LangString appRunningOkKill ${LANG_AmericanRevolutioneers} "${PRODUCTNAME} is running!$\nClick OK to put it down"
LangString chooseMaintenanceOption ${LANG_AmericanRevolutioneers} "Choose the maintenance to perform."
LangString chooseHowToInstall ${LANG_AmericanRevolutioneers} "Choose how you want to install ${PRODUCTNAME}."
LangString choowHowToInstall ${LANG_AmericanRevolutioneers} "Choose how you want to install ${PRODUCTNAME}."
LangString createDesktop ${LANG_AmericanRevolutioneers} "Set a shortcut upon thy desktop"
LangString dontUninstall ${LANG_AmericanRevolutioneers} "Do not uninstall"
LangString dontUninstallDowngrade ${LANG_AmericanRevolutioneers} "Do not uninstall (Downgrading without uninstall is disabled for this installer)"
LangString failedToKillApp ${LANG_AmericanRevolutioneers} "Failed to put down ${PRODUCTNAME}. Pray close it first, then try again."
LangString installingWebview2 ${LANG_AmericanRevolutioneers} "Installing WebView2..."
LangString newerVersionInstalled ${LANG_AmericanRevolutioneers} "A newer version of ${PRODUCTNAME} is already installed! It is not recommended that you install an older version. If you truly want this older version, it is better to uninstall the current one first. Select the operation you want to perform and click Proceed to continue."
LangString older ${LANG_AmericanRevolutioneers} "older"
LangString olderOrUnknownVersionInstalled ${LANG_AmericanRevolutioneers} "An $R4 version of ${PRODUCTNAME} is installed upon thy system. It is recommended that you uninstall the current version before installing. Select the operation you want to perform and click Proceed to continue."
LangString silentDowngrades ${LANG_AmericanRevolutioneers} "Downgrades are disabled for this installer, so the silent installer cannot proceed. Pray use the graphical installer instead.$\n"
LangString unableToUninstall ${LANG_AmericanRevolutioneers} "Unable to uninstall!"
LangString uninstallApp ${LANG_AmericanRevolutioneers} "Uninstall ${PRODUCTNAME}"
LangString uninstallBeforeInstalling ${LANG_AmericanRevolutioneers} "Uninstall before installing"
LangString unknown ${LANG_AmericanRevolutioneers} "unknown"
LangString webview2AbortError ${LANG_AmericanRevolutioneers} "Failed to install WebView2! The app cannot run without it. Try restarting the installer."
LangString webview2DownloadError ${LANG_AmericanRevolutioneers} "Error: Downloading WebView2 Failed - $0"
LangString webview2DownloadSuccess ${LANG_AmericanRevolutioneers} "WebView2 bootstrapper downloaded successfully"
LangString webview2Downloading ${LANG_AmericanRevolutioneers} "Downloading WebView2 bootstrapper..."
LangString webview2InstallError ${LANG_AmericanRevolutioneers} "Error: Installing WebView2 failed with exit code $1"
LangString webview2InstallSuccess ${LANG_AmericanRevolutioneers} "WebView2 installed successfully"
LangString deleteAppData ${LANG_AmericanRevolutioneers} "Delete the application data"
