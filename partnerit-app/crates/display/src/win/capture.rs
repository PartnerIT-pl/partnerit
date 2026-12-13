//! Pixels of the session's desktop by DXGI Desktop Duplication: BGRA rows, top-down, of the first output attached to
//! the desktop (in an RDP session the remote display adapter's, on the console the computer's own).
//!
//! Spike 9.16b chose it over GDI (`BitBlt`): three times the update rate for the same processor time, nothing to
//! compare while the desktop is idle, and a locked session gives black or an error instead of the last unlocked
//! picture. There is no GDI fallback for that last reason. The duplication must be opened again after every error:
//! each RDP connection gives the session a new output, and a desktop switch (the lock, the secure desktop)
//! invalidates it. Windows Graphics Capture was not used: it needs a WinRT apartment and a capture item per monitor
//! and draws a border, for nothing Desktop Duplication lacks for a whole desktop.

use windows::core::Interface;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_WAIT_TIMEOUT,
    DXGI_OUTDUPL_FRAME_INFO,
};

use super::ffi::from_wide;

/// One captured picture.
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

pub enum Grab {
    /// A new picture.
    Image(Image),
    /// Nothing changed within the wait.
    Same,
}

/// An open duplication of one output.
pub struct Duplication {
    device: ID3D11Device,
    ctx: ID3D11DeviceContext,
    dup: IDXGIOutputDuplication,
    staging: Option<ID3D11Texture2D>,
    adapter: String,
    output: String,
    width: u32,
    height: u32,
}

fn hr(e: windows::core::Error) -> String {
    format!("0x{:08X} {}", e.code().0 as u32, e.message())
}

impl Duplication {
    /// Opens the duplication of the first output attached to the desktop, on whichever adapter owns it.
    pub fn open() -> Result<Duplication, String> {
        unsafe {
            let factory: IDXGIFactory1 = CreateDXGIFactory1().map_err(|e| format!("CreateDXGIFactory1: {}", hr(e)))?;
            let mut found: Option<(IDXGIAdapter1, IDXGIOutput, String, String)> = None;
            'adapters: for i in 0..8 {
                let adapter: IDXGIAdapter1 = match factory.EnumAdapters1(i) {
                    Ok(a) => a,
                    Err(_) => break,
                };
                let ad = adapter.GetDesc1().map(|d| from_wide(d.Description.as_ptr())).unwrap_or_default();
                for j in 0..8 {
                    let output = match adapter.EnumOutputs(j) {
                        Ok(o) => o,
                        Err(_) => break,
                    };
                    let od = output.GetDesc().map_err(hr)?;
                    if od.AttachedToDesktop.as_bool() {
                        let name = from_wide(od.DeviceName.as_ptr());
                        found = Some((adapter.clone(), output, ad.clone(), name));
                        break 'adapters;
                    }
                }
            }
            let (adapter, output, ad, on) = found.ok_or_else(|| "no output attached to the desktop".to_string())?;
            let mut device: Option<ID3D11Device> = None;
            let mut ctx: Option<ID3D11DeviceContext> = None;
            D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut ctx),
            )
            .map_err(|e| format!("D3D11CreateDevice on {ad}: {}", hr(e)))?;
            let device = device.ok_or("no Direct3D device")?;
            let ctx = ctx.ok_or("no Direct3D device context")?;
            let out1: IDXGIOutput1 = output.cast().map_err(|e| format!("IDXGIOutput1: {}", hr(e)))?;
            let dup = out1.DuplicateOutput(&device).map_err(|e| format!("DuplicateOutput on {ad}/{on}: {}", hr(e)))?;
            let d = dup.GetDesc();
            Ok(Duplication { device, ctx, dup, staging: None, adapter: ad, output: on, width: d.ModeDesc.Width, height: d.ModeDesc.Height })
        }
    }

    /// The adapter, the output and the size, for the log.
    pub fn describe(&self) -> String {
        format!("adapter \"{}\", output {}, {}x{}", self.adapter, self.output, self.width, self.height)
    }

    /// The next picture, waiting at most `wait_ms` for the desktop to change.
    pub fn grab(&mut self, wait_ms: u32) -> Result<Grab, String> {
        unsafe {
            let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut res: Option<IDXGIResource> = None;
            if let Err(e) = self.dup.AcquireNextFrame(wait_ms, &mut info, &mut res) {
                if e.code() == DXGI_ERROR_WAIT_TIMEOUT {
                    return Ok(Grab::Same);
                }
                return Err(format!("AcquireNextFrame: {}", hr(e)));
            }
            let result = (|| {
                // Only the pointer moved: no new desktop image.
                if info.LastPresentTime == 0 && self.staging.is_some() {
                    return Ok(Grab::Same);
                }
                let tex: ID3D11Texture2D = res.as_ref().ok_or("no frame resource")?.cast().map_err(|e| format!("texture: {}", hr(e)))?;
                if self.staging.is_none() {
                    let mut desc = D3D11_TEXTURE2D_DESC::default();
                    tex.GetDesc(&mut desc);
                    desc.Usage = D3D11_USAGE_STAGING;
                    desc.BindFlags = 0;
                    desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
                    desc.MiscFlags = 0;
                    desc.MipLevels = 1;
                    desc.ArraySize = 1;
                    let mut st: Option<ID3D11Texture2D> = None;
                    self.device.CreateTexture2D(&desc, None, Some(&mut st)).map_err(|e| format!("CreateTexture2D: {}", hr(e)))?;
                    self.staging = st;
                    self.width = desc.Width;
                    self.height = desc.Height;
                }
                let st = self.staging.as_ref().ok_or("no staging texture")?;
                self.ctx.CopyResource(st, &tex);
                let mut m = D3D11_MAPPED_SUBRESOURCE::default();
                self.ctx.Map(st, 0, D3D11_MAP_READ, 0, Some(&mut m)).map_err(|e| format!("Map: {}", hr(e)))?;
                let (w, h) = (self.width as usize, self.height as usize);
                let mut bgra = vec![0u8; w * h * 4];
                for y in 0..h {
                    let src = std::slice::from_raw_parts((m.pData as *const u8).add(y * m.RowPitch as usize), w * 4);
                    bgra[y * w * 4..(y + 1) * w * 4].copy_from_slice(src);
                }
                self.ctx.Unmap(st, 0);
                Ok(Grab::Image(Image { width: self.width, height: self.height, bgra }))
            })();
            let _ = self.dup.ReleaseFrame();
            result
        }
    }
}
