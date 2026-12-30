//! Windows of the operating system and what the graphics device needs for them.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use rfb_client::SharedFramebuffer;
use rfb_config::decode_rgba_png;
use tokio::runtime::Handle as RuntimeHandle;
use winit::dpi::LogicalSize;
use winit::event::Modifiers;
use winit::event_loop::ActiveEventLoop;
#[cfg(windows)]
use winit::platform::windows::{IconExtWindows, WindowAttributesExtWindows, WindowExtWindows};
use winit::window::{Icon as WinitIcon, ResizeDirection, Window, WindowAttributes};

use super::{WindowRole, window_frame};
use crate::screen_copy::ScreenCopy;
use crate::theme::apply_theme;

/// Embedded 64×64 RGBA PNG application icon (filter-0) decoded at startup for OS windows.
pub(super) const APP_ICON_PNG: &[u8] =
    include_bytes!("../../../../packaging/assets/rustvnc-icon-64.png");

/// Decodes the embedded `RustVNC` application icon into a `winit` window icon.
pub(super) fn load_app_window_icon() -> Option<WinitIcon> {
    let (w, h, rgba) = decode_rgba_png(APP_ICON_PNG).ok()?;
    WinitIcon::from_rgba(rgba, w, h).ok()
}

pub(super) fn load_app_icon_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let (w, h, rgba) = decode_rgba_png(APP_ICON_PNG).ok()?;
    let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    Some(ctx.load_texture("app_logo_icon", img, egui::TextureOptions::LINEAR))
}

pub(super) fn viewer_window_attributes() -> WindowAttributes {
    let attrs = Window::default_attributes()
        .with_min_inner_size(LogicalSize::new(440.0, 320.0))
        .with_decorations(!window_frame::CUSTOM_FRAME);
    let icon = load_app_window_icon();
    #[cfg(windows)]
    let attrs = {
        // Let Windows choose its taskbar size from the multi-resolution ICO in build.rs.
        // Builds without a Windows resource compiler still have the embedded PNG.
        let taskbar = WinitIcon::from_resource(1, None)
            .ok()
            .or_else(|| icon.clone());
        // Keep Explorer from querying the icon before WM_SETICON or during GPU setup.
        attrs
            .with_taskbar_icon(taskbar)
            .with_skip_taskbar(true)
            .with_undecorated_shadow(true)
            .with_visible(false)
    };
    attrs.with_window_icon(icon)
}

#[cfg(windows)]
fn show_initialized_window(window: &Window) {
    window.set_visible(true);
    window.set_skip_taskbar(false);
}

/// Shared GPU adapter & device reused across all main and detached OS windows.
pub(super) struct GpuShared {
    pub(super) instance: wgpu::Instance,
    pub(super) adapter: wgpu::Adapter,
    pub(super) device: wgpu::Device,
    pub(super) queue: wgpu::Queue,
}

impl GpuShared {
    fn initialize(
        event_loop: &ActiveEventLoop,
        rt_handle: &RuntimeHandle,
        window: &Arc<Window>,
    ) -> Result<(Self, wgpu::Surface<'static>), String> {
        let try_backends = |backends| {
            let mut descriptor = wgpu::InstanceDescriptor::new_with_display_handle(Box::new(
                event_loop.owned_display_handle(),
            ));
            descriptor.backends = backends;
            let instance = wgpu::Instance::new(descriptor);
            let surface = instance
                .create_surface(Arc::clone(window))
                .map_err(|e| format!("failed to create wgpu surface: {e}"))?;
            let adapter = rt_handle
                .block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
                    power_preference: wgpu::PowerPreference::HighPerformance,
                    compatible_surface: Some(&surface),
                    force_fallback_adapter: false,
                    apply_limit_buckets: false,
                }))
                .map_err(|e| format!("no compatible GPU adapter found: {e}"))?;
            let (device, queue) = rt_handle
                .block_on(adapter.request_device(&wgpu::DeviceDescriptor::default()))
                .map_err(|e| format!("failed to request GPU device: {e}"))?;
            let gpu = Self {
                instance,
                adapter,
                device,
                queue,
            };
            Ok((gpu, surface))
        };

        let available = wgpu::Instance::enabled_backend_features();
        if let Some(requested) = wgpu::Backends::from_env().filter(|b| b.intersects(available)) {
            return try_backends(requested);
        }
        // Avoid probing the Vulkan loader on Windows when native DX12 is available.
        // Let wgpu compare all adapters if DX12 offers only software rendering.
        #[cfg(windows)]
        if available.contains(wgpu::Backends::DX12) {
            match try_backends(wgpu::Backends::DX12) {
                Ok((gpu, surface))
                    if gpu.adapter.get_info().device_type != wgpu::DeviceType::Cpu =>
                {
                    return Ok((gpu, surface));
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(target: "Viewer", %err, "DX12 unavailable, trying other GPU backends");
                    return try_backends(available - wgpu::Backends::DX12);
                }
            }
        }
        try_backends(available)
    }
}

pub(super) struct FbTexture {
    pub(super) texture: wgpu::Texture,
    pub(super) id: egui::TextureId,
    pub(super) size: (u16, u16),
    pub(super) generation: u64,
}

const fn texture_extent(width: u16, height: u16) -> wgpu::Extent3d {
    wgpu::Extent3d {
        width: width as u32,
        height: height as u32,
        depth_or_array_layers: 1,
    }
}

pub(super) struct WindowSurface {
    pub(super) window: Arc<Window>,
    pub(super) surface: wgpu::Surface<'static>,
    pub(super) surface_config: wgpu::SurfaceConfiguration,
    pub(super) egui_ctx: egui::Context,
    pub(super) egui_state: egui_winit::State,
    pub(super) egui_renderer: egui_wgpu::Renderer,
    pub(super) repaint_at: Option<Instant>,
    pub(super) fb_textures: HashMap<u64, FbTexture>,
    screen_copy: ScreenCopy,
    pub(super) thumbnails: HashMap<String, egui::TextureHandle>,
    pub(super) app_icon_tex: Option<egui::TextureHandle>,
    pub(super) role: WindowRole,
    pub(super) modifiers: Modifiers,
    pub(super) multi_pan: egui::Vec2,
    /// Pointer position in points while it is inside the window.
    pub(super) pointer: Option<egui::Pos2>,
}

impl WindowSurface {
    /// Window edge under the pointer, when the application draws the frame itself.
    pub(super) fn resize_direction(&self) -> Option<ResizeDirection> {
        if !window_frame::has_custom_frame(self.role)
            || self.window.fullscreen().is_some()
            || self.window.is_maximized()
        {
            return None;
        }
        #[allow(clippy::cast_possible_truncation)]
        let size = self
            .window
            .inner_size()
            .to_logical::<f32>(self.window.scale_factor());
        window_frame::resize_direction(self.pointer?, egui::vec2(size.width, size.height))
    }

    pub(super) fn new(
        event_loop: &ActiveEventLoop,
        rt_handle: &RuntimeHandle,
        shared: &mut Option<GpuShared>,
        window: Arc<Window>,
        role: WindowRole,
        dark_mode: bool,
    ) -> Result<Self, String> {
        let surface = if let Some(gpu) = shared.as_ref() {
            gpu.instance
                .create_surface(Arc::clone(&window))
                .map_err(|e| format!("failed to create wgpu surface: {e}"))?
        } else {
            let (gpu, surface) = GpuShared::initialize(event_loop, rt_handle, &window)?;
            let adapter_info = gpu.adapter.get_info();
            tracing::debug!(target: "Viewer", adapter = %adapter_info.name, backend = ?adapter_info.backend, "Selected GPU adapter");
            *shared = Some(gpu);
            surface
        };
        let gpu = shared
            .as_ref()
            .ok_or_else(|| "GPU shared state missing".to_owned())?;

        let phys = window.inner_size();
        let caps = surface.get_capabilities(&gpu.adapter);
        let surface_format = egui_wgpu::preferred_framebuffer_format(&caps.formats)
            .map_err(|e| format!("failed to select framebuffer format: {e}"))?;
        tracing::debug!(target: "Viewer", ?surface_format, "Selected framebuffer format");

        let surface_config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format: surface_format,
            color_space: wgpu::SurfaceColorSpace::Auto,
            width: phys.width.max(1),
            height: phys.height.max(1),
            present_mode: wgpu::PresentMode::Fifo,
            alpha_mode: caps
                .alpha_modes
                .first()
                .copied()
                .unwrap_or(wgpu::CompositeAlphaMode::Auto),
            view_formats: Vec::new(),
            desired_maximum_frame_latency: 2,
        };
        surface.configure(&gpu.device, &surface_config);
        let egui_ctx = egui::Context::default();
        crate::theme::configure_fonts(&egui_ctx);
        let _ = apply_theme(&egui_ctx, dark_mode);
        #[allow(clippy::cast_possible_truncation)]
        let pixels_per_point = window.scale_factor() as f32;
        let egui_state = egui_winit::State::new(
            egui_ctx.clone(),
            egui::ViewportId::ROOT,
            &window,
            Some(pixels_per_point),
            None,
            None,
        );
        let egui_renderer = egui_wgpu::Renderer::new(
            &gpu.device,
            surface_format,
            egui_wgpu::RendererOptions {
                dithering: false,
                ..Default::default()
            },
        );

        let app_icon_tex = load_app_icon_texture(&egui_ctx);

        #[cfg(windows)]
        show_initialized_window(&window);

        Ok(Self {
            window,
            surface,
            surface_config,
            egui_ctx,
            egui_state,
            egui_renderer,
            repaint_at: None,
            fb_textures: HashMap::new(),
            screen_copy: ScreenCopy::default(),
            thumbnails: HashMap::new(),
            app_icon_tex,
            role,
            modifiers: Modifiers::default(),
            multi_pan: egui::Vec2::ZERO,
            pointer: None,
        })
    }

    pub(super) fn resize_surface(&mut self, device: &wgpu::Device, width: u32, height: u32) {
        if (width, height) == (self.surface_config.width, self.surface_config.height) {
            return;
        }
        self.surface_config.width = width;
        self.surface_config.height = height;
        self.surface.configure(device, &self.surface_config);
    }

    pub(super) fn sync_framebuffer_texture(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        session_id: u64,
        fb: &SharedFramebuffer,
    ) -> Option<(egui::TextureId, u16, u16)> {
        let known = self
            .fb_textures
            .get(&session_id)
            .map(|t| (t.size, t.generation));
        // The screen is locked only inside `read`, not during the upload.
        if self.screen_copy.read(fb, known) {
            let size = self.screen_copy.size;
            if known.is_none_or(|(old_size, _)| old_size != size) {
                let texture = device.create_texture(&wgpu::TextureDescriptor {
                    label: Some("rfb_framebuffer"),
                    size: texture_extent(size.0, size.1),
                    mip_level_count: 1,
                    sample_count: 1,
                    dimension: wgpu::TextureDimension::D2,
                    // egui expects gamma-encoded bytes without sRGB decoding on sampling.
                    format: wgpu::TextureFormat::Rgba8Unorm,
                    usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
                    view_formats: &[],
                });
                let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
                let id = self.egui_renderer.register_native_texture(
                    device,
                    &view,
                    wgpu::FilterMode::Linear,
                );
                let created = FbTexture {
                    texture,
                    id,
                    size,
                    generation: 0,
                };
                if let Some(old) = self.fb_textures.insert(session_id, created) {
                    self.egui_renderer.free_texture(&old.id);
                }
            }
            if let Some(fb_tex) = self.fb_textures.get_mut(&session_id) {
                for (area, pixels) in self.screen_copy.areas() {
                    queue.write_texture(
                        wgpu::TexelCopyTextureInfo {
                            texture: &fb_tex.texture,
                            mip_level: 0,
                            origin: wgpu::Origin3d {
                                x: u32::from(area.x),
                                y: u32::from(area.y),
                                z: 0,
                            },
                            aspect: wgpu::TextureAspect::All,
                        },
                        pixels,
                        wgpu::TexelCopyBufferLayout {
                            offset: 0,
                            bytes_per_row: Some(u32::from(area.width) * 4),
                            rows_per_image: Some(u32::from(area.height)),
                        },
                        texture_extent(area.width, area.height),
                    );
                }
                fb_tex.generation = self.screen_copy.generation;
            }
        }

        self.fb_textures
            .get(&session_id)
            .map(|t| (t.id, t.size.0, t.size.1))
    }

    pub(super) fn show_thumbnails(&mut self, images: Vec<(String, egui::ColorImage)>) {
        self.thumbnails = images
            .into_iter()
            .map(|(id, image)| {
                let name = format!("thumb_{id}");
                let texture = self
                    .egui_ctx
                    .load_texture(name, image, egui::TextureOptions::LINEAR);
                (id, texture)
            })
            .collect();
    }
}
