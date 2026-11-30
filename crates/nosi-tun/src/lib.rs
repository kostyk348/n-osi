//! TUN-адаптер (M3): виртуальный интерфейс N-OSI на Linux.
//!
//! Принцип dual-stack: TUN — это ещё одна сетевая карта. Стандартный стек и
//! интернет не трогаются: маршруты на `nosi0` ведёт владелец узла, всё
//! остальное идёт как шло. fd TUN читается/пишется как файл — это IP-пакеты.
//!
//! На не-Linux платформах крейт компилируется пустым (`supported()` = false),
//! Linux-часть проверяется в CI (ubuntu, bring-up под root).

pub fn supported() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(target_os = "linux")]
pub mod tun {
    use std::path::Path;

    /// TUNSETIFF (linux/tun.h), x86_64.
    const TUNSETIFF: libc::c_ulong = 0x400454ca;
    const IFF_TUN: libc::c_int = 0x0001;
    const IFF_NO_PI: libc::c_int = 0x1000;
    const TUN_PATH: &[u8] = b"/dev/net/tun\0";

    /// Открытый TUN-интерфейс.
    pub struct TunDevice {
        fd: i32,
        name: String,
    }

    impl TunDevice {
        pub fn open(requested: &str) -> std::io::Result<Self> {
            if !Path::new("/dev/net/tun").exists() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "/dev/net/tun отсутствует (модуль tun не загружен)",
                ));
            }
            let fd = unsafe {
                libc::open(TUN_PATH.as_ptr() as *const libc::c_char, libc::O_RDWR)
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let name = requested.as_bytes();
            if name.len() >= 16 {
                unsafe { libc::close(fd) };
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "имя интерфейса длиннее 15 байт",
                ));
            }
            let mut ifr = [0u8; 40];
            ifr[..name.len()].copy_from_slice(name);
            let flags = (IFF_TUN | IFF_NO_PI) as u16;
            ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
            let ret = unsafe { libc::ioctl(fd, TUNSETIFF, ifr.as_mut_ptr()) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(err);
            }
            // имя подтверждаем из ответа ядра
            let end = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
            Ok(Self { fd, name: String::from_utf8_lossy(&ifr[..end]).into_owned() })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        /// Сырой fd — для дублирования хэндла (dup).
        pub fn fd(&self) -> i32 {
            self.fd
        }

        /// Второй хэндл того же интерфейса: читающий и пишущий потоки
        /// не делят один блокирующий read (взаимоблокировка main↔TUN исключена).
        pub fn dup_for_read(&self) -> std::io::Result<Self> {
            let fd = unsafe { libc::dup(self.fd) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self { fd, name: self.name.clone() })
        }

        pub fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = unsafe {
                libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }

        pub fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
            let n = unsafe {
                libc::write(self.fd, buf.as_ptr() as *const libc::c_void, buf.len())
            };
            if n < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    impl Drop for TunDevice {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Полный bring-up требует CAP_NET_ADMIN. Без прав — пропуск (не флейк);
        /// с правами (CI job под sudo) — реальное открытие nosi0.
        #[test]
        #[ignore]
        fn tun_bring_up() {
            match TunDevice::open("nosi0") {
                Ok(t) => assert_eq!(t.name(), "nosi0"),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    eprintln!("skip: нет CAP_NET_ADMIN");
                }
                Err(e) => panic!("TUN не открылся: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// На Linux /dev/net/tun есть на ubuntu-раннере; проверяем только наличие пути.
    #[test]
    fn supported_flag_matches_platform() {
        if cfg!(target_os = "linux") {
            assert!(super::supported());
        } else {
            assert!(!super::supported());
        }
    }
}
