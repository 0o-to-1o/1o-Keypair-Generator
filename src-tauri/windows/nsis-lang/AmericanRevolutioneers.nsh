; American Revolutioneers — MUI language file for the 1o installer
;
; Loaded by `!insertmacro MUI_LANGUAGEEX "<dir>" "AmericanRevolutioneers"`, which pairs it with
; AmericanRevolutioneers.nlf (language ID 1133) and — via LANGFILE_INCLUDE_WITHDEFAULT — falls back
; to the stock English.nsh for every MUI string this file does not override.
;
; **All on-screen strings are overridden on purpose.** A partial file still builds (the fallback
; covers the rest), but makensis then prints a `LangString "MUI_..." is missing` warning for every
; gap — the uninstaller and the Start-Menu page were the loud ones. Keeping the set complete means a
; silent build, and the removal of the app speaks colonial too.
;
; Tone: the app's `american_revolutioneers` locale (thy / hath / whilst / thou). Buttons keep their
; standard meaning so the wizard stays usable; `LANGDLL_*` is deliberately absent — the stock
; English.nsh guards those two with `!if 0` (the LangDLL plugin carries its own caption).

!insertmacro LANGFILE "AmericanRevolutioneers" "American Revolutioneers" "American Revolutioneers" "American Revolutioneers"

!ifdef MUI_WELCOMEPAGE
  ${LangFileString} MUI_TEXT_WELCOME_INFO_TITLE "Welcome to $(^NameDA) Setup"
  ${LangFileString} MUI_TEXT_WELCOME_INFO_TEXT "This assistant will guide thee through the installation of $(^NameDA).$\r$\n$\r$\nIt is wisdom to close all other works before thou beginnest, so that the files of the system may be renewed without a reboot.$\r$\n$\r$\n$_CLICK"
!endif

!ifdef MUI_UNWELCOMEPAGE
  ${LangFileString} MUI_UNTEXT_WELCOME_INFO_TITLE "Welcome to $(^NameDA) Uninstall"
  ${LangFileString} MUI_UNTEXT_WELCOME_INFO_TEXT "This assistant will guide thee through the removal of $(^NameDA).$\r$\n$\r$\nBefore thou beginnest, see to it that $(^NameDA) is not running.$\r$\n$\r$\n$_CLICK"
!endif

!ifdef MUI_LICENSEPAGE
  ${LangFileString} MUI_TEXT_LICENSE_TITLE "License Agreement"
  ${LangFileString} MUI_TEXT_LICENSE_SUBTITLE "Pray review the terms of the licence before thou installest $(^NameDA)."
  ${LangFileString} MUI_INNERTEXT_LICENSE_BOTTOM "If thou acceptest the terms of the agreement, click I Agree to continue. Thou must accept the agreement to install $(^NameDA)."
  ${LangFileString} MUI_INNERTEXT_LICENSE_BOTTOM_CHECKBOX "If thou acceptest the terms of the agreement, mark the box below. Thou must accept the agreement to install $(^NameDA). $_CLICK"
  ${LangFileString} MUI_INNERTEXT_LICENSE_BOTTOM_RADIOBUTTONS "If thou acceptest the terms of the agreement, choose the first option below. Thou must accept the agreement to install $(^NameDA). $_CLICK"
!endif

!ifdef MUI_UNLICENSEPAGE
  ${LangFileString} MUI_UNTEXT_LICENSE_TITLE "License Agreement"
  ${LangFileString} MUI_UNTEXT_LICENSE_SUBTITLE "Pray review the terms of the licence before $(^NameDA) departeth."
  ${LangFileString} MUI_UNINNERTEXT_LICENSE_BOTTOM "If thou acceptest the terms of the agreement, click I Agree to continue. Thou must accept the agreement to remove $(^NameDA)."
  ${LangFileString} MUI_UNINNERTEXT_LICENSE_BOTTOM_CHECKBOX "If thou acceptest the terms of the agreement, mark the box below. Thou must accept the agreement to remove $(^NameDA). $_CLICK"
  ${LangFileString} MUI_UNINNERTEXT_LICENSE_BOTTOM_RADIOBUTTONS "If thou acceptest the terms of the agreement, choose the first option below. Thou must accept the agreement to remove $(^NameDA). $_CLICK"
!endif

!ifdef MUI_LICENSEPAGE | MUI_UNLICENSEPAGE
  ${LangFileString} MUI_INNERTEXT_LICENSE_TOP "Press Page Down to read the rest of the agreement."
!endif

!ifdef MUI_COMPONENTSPAGE
  ${LangFileString} MUI_TEXT_COMPONENTS_TITLE "Choose Components"
  ${LangFileString} MUI_TEXT_COMPONENTS_SUBTITLE "Choose which parts of $(^NameDA) thou wouldst install."
!endif

!ifdef MUI_UNCOMPONENTSPAGE
  ${LangFileString} MUI_UNTEXT_COMPONENTS_TITLE "Choose Components"
  ${LangFileString} MUI_UNTEXT_COMPONENTS_SUBTITLE "Choose which parts of $(^NameDA) thou wouldst remove."
!endif

!ifdef MUI_COMPONENTSPAGE | MUI_UNCOMPONENTSPAGE
  ${LangFileString} MUI_INNERTEXT_COMPONENTS_DESCRIPTION_TITLE "Description"
  !ifndef NSIS_CONFIG_COMPONENTPAGE_ALTERNATIVE
    ${LangFileString} MUI_INNERTEXT_COMPONENTS_DESCRIPTION_INFO "Rest thy mouse upon a part to read its description."
  !else
    ${LangFileString} MUI_INNERTEXT_COMPONENTS_DESCRIPTION_INFO "Choose a part to read its description."
  !endif
!endif

!ifdef MUI_DIRECTORYPAGE
  ${LangFileString} MUI_TEXT_DIRECTORY_TITLE "Choose where it shall dwell"
  ${LangFileString} MUI_TEXT_DIRECTORY_SUBTITLE "Choose the folder wherein to install $(^NameDA)."
!endif

!ifdef MUI_UNDIRECTORYPAGE
  ${LangFileString} MUI_UNTEXT_DIRECTORY_TITLE "Choose whence it shall depart"
  ${LangFileString} MUI_UNTEXT_DIRECTORY_SUBTITLE "Choose the folder from which to remove $(^NameDA)."
!endif

!ifdef MUI_INSTFILESPAGE
  ${LangFileString} MUI_TEXT_INSTALLING_TITLE "Installing"
  ${LangFileString} MUI_TEXT_INSTALLING_SUBTITLE "Pray wait whilst $(^NameDA) is being installed."
  ${LangFileString} MUI_TEXT_FINISH_TITLE "Installation complete"
  ${LangFileString} MUI_TEXT_FINISH_SUBTITLE "The fitting out was carried through."
  ${LangFileString} MUI_TEXT_ABORT_TITLE "Installation aborted"
  ${LangFileString} MUI_TEXT_ABORT_SUBTITLE "The fitting out was not carried through."
!endif

!ifdef MUI_UNINSTFILESPAGE
  ${LangFileString} MUI_UNTEXT_UNINSTALLING_TITLE "Removing"
  ${LangFileString} MUI_UNTEXT_UNINSTALLING_SUBTITLE "Pray wait whilst $(^NameDA) is being removed."
  ${LangFileString} MUI_UNTEXT_FINISH_TITLE "Removal complete"
  ${LangFileString} MUI_UNTEXT_FINISH_SUBTITLE "The removal was carried through."
  ${LangFileString} MUI_UNTEXT_ABORT_TITLE "Removal aborted"
  ${LangFileString} MUI_UNTEXT_ABORT_SUBTITLE "The removal was not carried through."
!endif

!ifdef MUI_FINISHPAGE
  ${LangFileString} MUI_TEXT_FINISH_INFO_TITLE "Completing $(^NameDA) Setup"
  ${LangFileString} MUI_TEXT_FINISH_INFO_TEXT "$(^NameDA) hath been installed upon thy computer.$\r$\n$\r$\nClick Finish to close Setup."
  ${LangFileString} MUI_TEXT_FINISH_INFO_REBOOT "Thy computer must be restarted to finish the installation of $(^NameDA). Wilt thou restart it now?"
!endif

!ifdef MUI_UNFINISHPAGE
  ${LangFileString} MUI_UNTEXT_FINISH_INFO_TITLE "Completing $(^NameDA) Uninstall"
  ${LangFileString} MUI_UNTEXT_FINISH_INFO_TEXT "$(^NameDA) hath been removed from thy computer.$\r$\n$\r$\nClick Finish to close Setup."
  ${LangFileString} MUI_UNTEXT_FINISH_INFO_REBOOT "Thy computer must be restarted to finish the removal of $(^NameDA). Wilt thou restart it now?"
!endif

!ifdef MUI_FINISHPAGE | MUI_UNFINISHPAGE
  ${LangFileString} MUI_TEXT_FINISH_REBOOTNOW "Restart now"
  ${LangFileString} MUI_TEXT_FINISH_REBOOTLATER "I shall restart it later myself"
  ${LangFileString} MUI_TEXT_FINISH_RUN "&Run $(^NameDA)"
  ${LangFileString} MUI_TEXT_FINISH_SHOWREADME "&Show Readme"
  ${LangFileString} MUI_BUTTONTEXT_FINISH "&Finish"
!endif

!ifdef MUI_STARTMENUPAGE
  ${LangFileString} MUI_TEXT_STARTMENU_TITLE "Choose Start Menu Folder"
  ${LangFileString} MUI_TEXT_STARTMENU_SUBTITLE "Choose a Start Menu folder for the $(^NameDA) shortcuts."
  ${LangFileString} MUI_INNERTEXT_STARTMENU_TOP "Choose the Start Menu folder wherein the shortcuts shall be placed. Thou mayest also enter a name to make a new folder."
  ${LangFileString} MUI_INNERTEXT_STARTMENU_CHECKBOX "Make no shortcuts"
!endif

!ifdef MUI_UNCONFIRMPAGE
  ${LangFileString} MUI_UNTEXT_CONFIRM_TITLE "Remove $(^NameDA)"
  ${LangFileString} MUI_UNTEXT_CONFIRM_SUBTITLE "Remove $(^NameDA) from thy computer."
!endif

!ifdef MUI_ABORTWARNING
  ${LangFileString} MUI_TEXT_ABORTWARNING "Art thou certain thou wouldst quit $(^Name) Setup?"
!endif

!ifdef MUI_UNABORTWARNING
  ${LangFileString} MUI_UNTEXT_ABORTWARNING "Art thou certain thou wouldst quit $(^Name) Uninstall?"
!endif

!ifdef MULTIUSER_INSTALLMODEPAGE
  ${LangFileString} MULTIUSER_TEXT_INSTALLMODE_TITLE "Choose Users"
  ${LangFileString} MULTIUSER_TEXT_INSTALLMODE_SUBTITLE "Choose for which users thou wouldst install $(^NameDA)."
  ${LangFileString} MULTIUSER_INNERTEXT_INSTALLMODE_TOP "Choose whether to install $(^NameDA) for thyself alone or for all users of this computer. $(^ClickNext)"
  ${LangFileString} MULTIUSER_INNERTEXT_INSTALLMODE_ALLUSERS "Install for all who use this computer"
  ${LangFileString} MULTIUSER_INNERTEXT_INSTALLMODE_CURRENTUSER "Install for me alone"
!endif
