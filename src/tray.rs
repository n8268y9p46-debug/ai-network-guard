use anyhow::{Context, Result, ensure};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, POINT},
    System::Threading::CreateMutexW,
    UI::{Shell::*, WindowsAndMessaging::*},
};

pub(super) const CLASS_NAME: &str = "HullCityCN.AiNetworkGuard.Tray";
pub(super) const NOTIFICATION: u32 = WM_APP + 40;
const ICON_ID: u32 = 1;
const KEY_SELECT: u32 = NIN_SELECT | 1;
const OPEN: i32 = 1;
const EXIT: i32 = 2;

pub(super) fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub(super) struct Instance(HANDLE);

impl Instance {
    pub fn acquire(show_message: u32) -> Result<Option<Self>> {
        let reopen = || {
            let window = unsafe { FindWindowW(wide(CLASS_NAME).as_ptr(), null()) };
            if window.is_null() {
                return false;
            }
            unsafe {
                let mut pid = 0;
                GetWindowThreadProcessId(window, &mut pid);
                if pid != 0 {
                    AllowSetForegroundWindow(pid);
                }
                PostMessageW(window, show_message, 0, 0) != 0
            }
        };
        if reopen() {
            return Ok(None);
        }
        let name = wide(r"Local\HullCityCN.AiNetworkGuard.Desktop");
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        let error = unsafe { GetLastError() };
        if handle.is_null() {
            return Err(std::io::Error::from_raw_os_error(error as i32))
                .context("无法打开程序实例");
        }
        let instance = Self(handle);
        if error == ERROR_ALREADY_EXISTS {
            for _ in 0..10 {
                if reopen() {
                    return Ok(None);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            anyhow::bail!("断网器已运行，请从 Windows 通知区域打开");
        }
        Ok(Some(instance))
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub(super) struct Tray {
    window: HWND,
    icon: HICON,
    pub taskbar_created: u32,
    pub show_message: u32,
    pub visible: bool,
    version_four: bool,
    tip: String,
}

impl Tray {
    pub fn new(window: HWND, icon: HICON, show_message: u32) -> Result<Self> {
        let taskbar_created = unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) };
        ensure!(taskbar_created != 0, "无法注册 Explorer 恢复通知");
        for message in [taskbar_created, show_message, NOTIFICATION] {
            // Explorer can have a lower integrity level than an elevated guard. Only
            // presentation notifications are admitted from it, never control commands.
            unsafe { ChangeWindowMessageFilterEx(window, message, MSGFLT_ALLOW, null_mut()) };
        }
        let mut tray = Self {
            window,
            icon,
            taskbar_created,
            show_message,
            visible: false,
            version_four: false,
            tip: "AI 网络断网器".into(),
        };
        tray.install();
        Ok(tray)
    }

    fn data(&self) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.window,
            uID: ICON_ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
            uCallbackMessage: NOTIFICATION,
            hIcon: self.icon,
            ..Default::default()
        };
        for (slot, unit) in data.szTip.iter_mut().take(127).zip(self.tip.encode_utf16()) {
            *slot = unit;
        }
        data
    }

    pub fn install(&mut self) {
        let mut data = self.data();
        self.visible = unsafe { Shell_NotifyIconW(NIM_ADD, &data) } != 0;
        self.version_four = false;
        if self.visible {
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            self.version_four = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &data) } != 0;
        }
    }

    pub fn update(&mut self, status: &str) {
        let tip = format!("AI 网络断网器 · {status}");
        if tip != self.tip {
            self.tip = tip;
            if self.visible {
                unsafe { Shell_NotifyIconW(NIM_MODIFY, &self.data()) };
            }
        }
    }

    pub fn action(&self, lparam: isize) -> TrayAction {
        if self.version_four {
            let identifier = (lparam as usize >> 16) & 0xffff;
            if identifier != ICON_ID as usize {
                return TrayAction::Ignore;
            }
        }
        let event = (lparam & 0xffff) as u32;
        match event {
            NIN_SELECT | KEY_SELECT | WM_LBUTTONUP | WM_LBUTTONDBLCLK => TrayAction::Show,
            WM_CONTEXTMENU => TrayAction::Menu,
            WM_RBUTTONUP if !self.version_four => TrayAction::Menu,
            _ => TrayAction::Ignore,
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        if self.visible {
            unsafe { Shell_NotifyIconW(NIM_DELETE, &self.data()) };
        }
    }
}

pub(super) enum TrayAction {
    Show,
    Menu,
    Ignore,
}

pub(super) fn show(window: HWND) {
    unsafe {
        ShowWindow(window, SW_RESTORE);
        SetForegroundWindow(window);
    }
}

pub(super) fn menu(window: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        AppendMenuW(
            menu,
            MF_STRING,
            OPEN as usize,
            wide("打开控制面板").as_ptr(),
        );
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, EXIT as usize, wide("退出断网器").as_ptr());
        SetMenuDefaultItem(menu, OPEN as u32, 0);
        let mut point = POINT::default();
        GetCursorPos(&mut point);
        SetForegroundWindow(window);
        let command = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            window,
            null(),
        );
        DestroyMenu(menu);
        PostMessageW(window, WM_NULL, 0, 0);
        match command {
            OPEN => show(window),
            EXIT => {
                DestroyWindow(window);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_four_notifications_require_the_guard_icon_id() {
        let tray = Tray {
            window: null_mut(),
            icon: null_mut(),
            taskbar_created: 0,
            show_message: 0,
            visible: false,
            version_four: true,
            tip: String::new(),
        };
        let own = (ICON_ID as isize) << 16;
        assert!(matches!(
            tray.action(own | NIN_SELECT as isize),
            TrayAction::Show
        ));
        assert!(matches!(
            tray.action(own | WM_CONTEXTMENU as isize),
            TrayAction::Menu
        ));
        assert!(matches!(
            tray.action(WM_CONTEXTMENU as isize),
            TrayAction::Ignore
        ));
    }
}
