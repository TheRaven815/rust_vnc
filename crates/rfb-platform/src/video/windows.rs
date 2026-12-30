//! H.264 encoder and decoder of Media Foundation.
#![allow(unsafe_code)]

use std::ffi::{CStr, c_void};
use std::mem::ManuallyDrop;
use std::sync::OnceLock;
use std::time::Instant;

use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
    D3D11CreateDevice, ID3D11Device, ID3D11Multithread,
};
use windows::Win32::Media::MediaFoundation::{
    CMSH264DecoderMFT, CODECAPI_AVEncCommonMeanBitRate, CODECAPI_AVEncCommonRateControlMode,
    CODECAPI_AVEncMPVDefaultBPictureCount, CODECAPI_AVEncMPVGOPSize,
    CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode, ICodecAPI, IMF2DBuffer,
    IMFActivate, IMFAttributes, IMFDXGIDeviceManager, IMFMediaBuffer, IMFMediaEventGenerator,
    IMFMediaType, IMFSample, IMFTransform, METransformHaveOutput, METransformNeedInput,
    MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NONE,
    MF_LOW_LATENCY, MF_MT_AVG_BITRATE, MF_MT_DEFAULT_STRIDE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE,
    MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MPEG_SEQUENCE_HEADER, MF_MT_PIXEL_ASPECT_RATIO,
    MF_MT_SUBTYPE, MF_MT_VIDEO_NOMINAL_RANGE, MF_MT_VIDEO_PROFILE, MF_MT_YUV_MATRIX,
    MF_SA_D3D11_AWARE, MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION,
    MFMediaType_Video, MFNominalRange_16_235, MFSTARTUP_LITE, MFT_CATEGORY_VIDEO_ENCODER,
    MFT_ENUM_FLAG, MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT,
    MFT_FRIENDLY_NAME_Attribute, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
    MFVideoTransferMatrix_BT601, eAVEncCommonRateControlMode_LowDelayVBR, eAVEncH264VProfile_High,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, CoIncrementMTAUsage, CoTaskMemFree,
};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{Error, GUID, HRESULT, Interface, PCSTR, w};

use super::{EncoderKind, EncoderSettings, Picture, VideoError};

/// Pictures per second the encoder plans with. Real ones can come at any pace.
const FRAME_RATE: u32 = 30;
/// Viewers get every picture, so key frames are only needed at the start.
const PICTURES_PER_KEY_FRAME: u32 = 3000;

impl From<Error> for VideoError {
    fn from(err: Error) -> Self {
        Self::new(err.to_string())
    }
}

type Create = unsafe extern "system" fn(*mut *mut c_void) -> HRESULT;
type CreateBuffer = unsafe extern "system" fn(u32, *mut *mut c_void) -> HRESULT;
type CreateManager = unsafe extern "system" fn(*mut u32, *mut *mut c_void) -> HRESULT;
type EnumTransforms = unsafe extern "system" fn(
    GUID,
    MFT_ENUM_FLAG,
    *const MFT_REGISTER_TYPE_INFO,
    *const MFT_REGISTER_TYPE_INFO,
    *mut *mut Option<IMFActivate>,
    *mut u32,
) -> HRESULT;

/// Functions of `mfplat.dll`. Windows N and some servers do not have it, so this program would not
/// even start there if it was linked to it.
struct MediaFoundation {
    create_sample: Create,
    create_media_type: Create,
    create_memory_buffer: CreateBuffer,
    create_device_manager: CreateManager,
    enum_transforms: EnumTransforms,
}

impl MediaFoundation {
    /// Loads and starts Media Foundation once. It stays active until the program ends.
    fn get() -> Result<&'static Self, VideoError> {
        static LOADED: OnceLock<Result<MediaFoundation, VideoError>> = OnceLock::new();
        LOADED
            .get_or_init(Self::load)
            .as_ref()
            .map_err(Clone::clone)
    }

    fn load() -> Result<Self, VideoError> {
        // SAFETY: The function types match the documented signatures in `mfapi.h`, and the library
        // is never unloaded.
        unsafe {
            // Lets every thread use COM objects without preparing itself first.
            CoIncrementMTAUsage()?;
            let library = LoadLibraryExW(w!("mfplat.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)?;
            let startup: unsafe extern "system" fn(u32, u32) -> HRESULT =
                std::mem::transmute(function(library, c"MFStartup")?);
            startup(MF_VERSION, MFSTARTUP_LITE).ok()?;
            Ok(Self {
                create_sample: std::mem::transmute::<*const c_void, Create>(function(
                    library,
                    c"MFCreateSample",
                )?),
                create_media_type: std::mem::transmute::<*const c_void, Create>(function(
                    library,
                    c"MFCreateMediaType",
                )?),
                create_memory_buffer: std::mem::transmute::<*const c_void, CreateBuffer>(function(
                    library,
                    c"MFCreateMemoryBuffer",
                )?),
                create_device_manager: std::mem::transmute::<*const c_void, CreateManager>(
                    function(library, c"MFCreateDXGIDeviceManager")?,
                ),
                enum_transforms: std::mem::transmute::<*const c_void, EnumTransforms>(function(
                    library,
                    c"MFTEnumEx",
                )?),
            })
        }
    }

    fn media_type(&self) -> Result<IMFMediaType, Error> {
        // SAFETY: On success the function stores an owned `IMFMediaType`.
        unsafe { created(|out| (self.create_media_type)(out)) }
    }

    fn device_manager(&self, device: &ID3D11Device) -> Result<IMFDXGIDeviceManager, Error> {
        let mut token = 0;
        // SAFETY: On success the function stores an owned `IMFDXGIDeviceManager` and its token.
        unsafe {
            let manager: IMFDXGIDeviceManager =
                created(|out| (self.create_device_manager)(&raw mut token, out))?;
            manager.ResetDevice(device, token)?;
            Ok(manager)
        }
    }

    /// Creates a sample with a buffer for `len` bytes.
    fn sample(&self, len: usize) -> Result<IMFSample, Error> {
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        // SAFETY: On success the functions store an owned `IMFSample` and `IMFMediaBuffer`.
        unsafe {
            let sample: IMFSample = created(|out| (self.create_sample)(out))?;
            let buffer: IMFMediaBuffer = created(|out| (self.create_memory_buffer)(len, out))?;
            sample.AddBuffer(&buffer)?;
            Ok(sample)
        }
    }

    /// Creates a sample with a copy of `data`.
    fn sample_with(&self, data: &[u8], time: i64) -> Result<IMFSample, Error> {
        let sample = self.sample(data.len())?;
        // SAFETY: The locked buffer has room for `data.len()` bytes and is unlocked before use.
        unsafe {
            let buffer = sample.GetBufferByIndex(0)?;
            let mut target = std::ptr::null_mut();
            buffer.Lock(&raw mut target, None, None)?;
            std::ptr::copy_nonoverlapping(data.as_ptr(), target, data.len());
            buffer.Unlock()?;
            buffer.SetCurrentLength(u32::try_from(data.len()).unwrap_or(u32::MAX))?;
            sample.SetSampleTime(time)?;
            sample.SetSampleDuration(10_000_000 / i64::from(FRAME_RATE))?;
        }
        Ok(sample)
    }

    /// Lists H.264 encoders that take NV12, the best one first.
    fn encoders(&self, flags: MFT_ENUM_FLAG) -> Result<Vec<IMFActivate>, Error> {
        let video = |subtype| MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: subtype,
        };
        let (input, output) = (video(MFVideoFormat_NV12), video(MFVideoFormat_H264));
        let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count = 0;
        // SAFETY: On success `list` has `count` owned elements in memory the caller frees.
        unsafe {
            (self.enum_transforms)(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags | MFT_ENUM_FLAG_SORTANDFILTER,
                &raw const input,
                &raw const output,
                &raw mut list,
                &raw mut count,
            )
            .ok()?;
            let encoders = (0..count as usize)
                .filter_map(|index| list.add(index).read())
                .collect();
            CoTaskMemFree(Some(list.cast()));
            Ok(encoders)
        }
    }
}

/// # Safety
/// `library` must be loaded. The caller casts the result to the right function type.
unsafe fn function(library: HMODULE, name: &CStr) -> Result<*const c_void, Error> {
    // SAFETY: `name` ends with a zero byte.
    unsafe { GetProcAddress(library, PCSTR(name.as_ptr().cast())) }
        .map(|function| function as *const c_void)
        .ok_or_else(Error::from_thread)
}

/// # Safety
/// `create` must store an owned pointer to a `T` when it succeeds.
unsafe fn created<T: Interface>(
    create: impl FnOnce(*mut *mut c_void) -> HRESULT,
) -> Result<T, Error> {
    let mut object = std::ptr::null_mut();
    create(&raw mut object).ok()?;
    // SAFETY: Guaranteed by the caller.
    Ok(unsafe { T::from_raw(object) })
}

const fn pair(high: u32, low: u32) -> u64 {
    ((high as u64) << 32) | low as u64
}

fn constant(value: i32) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// Describes uncompressed NV12 or H.264 pictures.
fn video_type(
    api: &MediaFoundation,
    subtype: &GUID,
    settings: EncoderSettings,
) -> Result<IMFMediaType, Error> {
    let kind = api.media_type()?;
    let size = pair(settings.width.into(), settings.height.into());
    // SAFETY: Only sets attributes of a new object.
    unsafe {
        kind.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        kind.SetGUID(&MF_MT_SUBTYPE, subtype)?;
        kind.SetUINT64(&MF_MT_FRAME_SIZE, size)?;
        kind.SetUINT64(&MF_MT_FRAME_RATE, pair(FRAME_RATE, 1))?;
        kind.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pair(1, 1))?;
        kind.SetUINT32(
            &MF_MT_INTERLACE_MODE,
            constant(MFVideoInterlace_Progressive.0),
        )?;
        kind.SetUINT32(&MF_MT_YUV_MATRIX, constant(MFVideoTransferMatrix_BT601.0))?;
        kind.SetUINT32(
            &MF_MT_VIDEO_NOMINAL_RANGE,
            constant(MFNominalRange_16_235.0),
        )?;
    }
    Ok(kind)
}

/// Changes a codec setting that not every driver knows.
fn configure(codec: &ICodecAPI, setting: &GUID, value: &VARIANT) {
    // SAFETY: Both pointers are valid during the call. Drivers check the value.
    let _ = unsafe { codec.SetValue(setting, value) };
}

/// Gets the next finished sample. `Ok(None)` means the transform needs more input first or
/// changed its output format, which `changed` tells.
fn next_output(
    api: &MediaFoundation,
    transform: &IMFTransform,
    changed: &mut bool,
) -> Result<Option<IMFSample>, Error> {
    // SAFETY: The buffer is initialized, and its owned parts are released exactly once.
    unsafe {
        let info = transform.GetOutputStreamInfo(0)?;
        let provided =
            MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0;
        let own = if info.dwFlags & constant(provided) == 0 {
            Some(api.sample(info.cbSize as usize)?)
        } else {
            None
        };
        let mut output = [MFT_OUTPUT_DATA_BUFFER {
            pSample: ManuallyDrop::new(own),
            ..Default::default()
        }];
        let mut status = 0;
        let result = transform.ProcessOutput(0, &mut output, &raw mut status);
        let [output] = output;
        let sample = ManuallyDrop::into_inner(output.pSample);
        drop(ManuallyDrop::into_inner(output.pEvents));
        match result {
            Ok(()) => Ok(sample),
            Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(None),
            Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                *changed = true;
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}

/// Runs `read` on the bytes of `sample`.
fn with_bytes<T>(sample: &IMFSample, read: impl FnOnce(&[u8]) -> T) -> Result<T, Error> {
    // SAFETY: The locked memory stays valid for `len` bytes until it is unlocked.
    unsafe {
        let buffer = sample.ConvertToContiguousBuffer()?;
        let (mut data, mut len) = (std::ptr::null_mut(), 0);
        buffer.Lock(&raw mut data, None, Some(&raw mut len))?;
        let result = if data.is_null() {
            read(&[])
        } else {
            read(std::slice::from_raw_parts(data, len as usize))
        };
        buffer.Unlock()?;
        Ok(result)
    }
}

pub(super) struct Encoder {
    api: &'static MediaFoundation,
    activate: IMFActivate,
    transform: IMFTransform,
    /// Hardware encoders announce with events when they take or have a picture.
    events: Option<IMFMediaEventGenerator>,
    /// Pictures the encoder asked for and did not get yet.
    wanted: u32,
    name: String,
    picture_len: usize,
    started: Instant,
    first: bool,
}

impl std::fmt::Debug for Encoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Encoder")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Encoder {
    pub(super) fn open(settings: EncoderSettings) -> Result<Self, VideoError> {
        let api = MediaFoundation::get()?;
        let kind = match settings.kind {
            EncoderKind::Hardware => MFT_ENUM_FLAG_HARDWARE,
            EncoderKind::Software => MFT_ENUM_FLAG_SYNCMFT,
        };
        let mut reason = VideoError::new("this computer has no such H.264 encoder");
        for activate in api.encoders(kind)? {
            // Some drivers only fail with the first picture, for example without a screen.
            let opened = Self::open_one(api, activate.clone(), settings)
                .and_then(|encoder| encoder.tested(settings));
            match opened {
                Ok(Some(encoder)) => return Ok(encoder),
                Ok(None) => return Self::open_one(api, activate, settings),
                Err(err) => reason = err,
            }
        }
        Err(reason)
    }

    fn open_one(
        api: &'static MediaFoundation,
        activate: IMFActivate,
        settings: EncoderSettings,
    ) -> Result<Self, VideoError> {
        let name = text(&activate, &MFT_FRIENDLY_NAME_Attribute);
        // SAFETY: COM calls on live objects in the documented order for encoders.
        unsafe {
            let transform: IMFTransform = activate.ActivateObject()?;
            let mut asynchronous = false;
            if let Ok(attributes) = transform.GetAttributes() {
                asynchronous = attributes.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0;
                if asynchronous {
                    attributes.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)?;
                }
                let _ = attributes.SetUINT32(&MF_LOW_LATENCY, 1);
            }
            if let Ok(codec) = transform.cast::<ICodecAPI>() {
                for (setting, value) in [
                    (
                        &CODECAPI_AVEncCommonRateControlMode,
                        VARIANT::from(constant(eAVEncCommonRateControlMode_LowDelayVBR.0)),
                    ),
                    (
                        &CODECAPI_AVEncCommonMeanBitRate,
                        VARIANT::from(settings.bitrate),
                    ),
                    (&CODECAPI_AVLowLatencyMode, VARIANT::from(true)),
                    (&CODECAPI_AVEncMPVDefaultBPictureCount, VARIANT::from(0u32)),
                    (
                        &CODECAPI_AVEncMPVGOPSize,
                        VARIANT::from(PICTURES_PER_KEY_FRAME),
                    ),
                ] {
                    configure(&codec, setting, &value);
                }
            }

            let output = video_type(api, &MFVideoFormat_H264, settings)?;
            output.SetUINT32(&MF_MT_AVG_BITRATE, settings.bitrate)?;
            output.SetUINT32(&MF_MT_VIDEO_PROFILE, constant(eAVEncH264VProfile_High.0))?;
            transform.SetOutputType(0, &output, 0)?;
            let input = video_type(api, &MFVideoFormat_NV12, settings)?;
            transform.SetInputType(0, &input, 0)?;

            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
            transform.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            let events = if asynchronous {
                Some(transform.cast()?)
            } else {
                None
            };
            Ok(Self {
                api,
                activate,
                transform,
                events,
                wanted: 0,
                name,
                picture_len: black(settings).len(),
                started: Instant::now(),
                first: true,
            })
        }
    }

    /// Encodes something to see if it works. Returns `None` if the encoder cannot start a new
    /// stream afterwards. Otherwise it is used further, because its first picture takes long.
    fn tested(mut self, settings: EncoderSettings) -> Result<Option<Self>, VideoError> {
        let picture = black(settings);
        self.encode(&picture)?;
        self.start_again();
        let can_start_again = has_unit(&self.encode(&picture)?, KEY_PICTURE);
        self.start_again();
        Ok(can_start_again.then_some(self))
    }

    /// Makes the next picture one that does not need the previous ones.
    fn start_again(&mut self) {
        if let Ok(codec) = self.transform.cast::<ICodecAPI>() {
            configure(
                &codec,
                &CODECAPI_AVEncVideoForceKeyFrame,
                &VARIANT::from(1u32),
            );
        }
        self.first = true;
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn encode(&mut self, nv12: &[u8]) -> Result<Vec<u8>, VideoError> {
        if nv12.len() != self.picture_len {
            return Err(VideoError::new("picture with a wrong size"));
        }
        let time = i64::try_from(self.started.elapsed().as_nanos() / 100).unwrap_or(0);
        let sample = self.api.sample_with(nv12, time)?;
        while self.events.is_some() && self.wanted == 0 {
            self.next_event()?;
        }
        // SAFETY: The transform is ready for input: it asked for it, or it has no output left.
        unsafe { self.transform.ProcessInput(0, &sample, 0)? };
        self.wanted = self.wanted.saturating_sub(1);

        let mut data = Vec::new();
        while data.is_empty() {
            if self.events.is_some() {
                while !self.next_event()? {}
            }
            let mut changed = false;
            match next_output(self.api, &self.transform, &mut changed)? {
                Some(sample) => with_bytes(&sample, |bytes| data.extend_from_slice(bytes))?,
                None if changed => self.accept_output_type()?,
                None if self.events.is_none() => {
                    return Err(VideoError::new("the encoder holds pictures back"));
                }
                None => {}
            }
        }
        if std::mem::take(&mut self.first) && !has_unit(&data, PARAMETERS) {
            data.splice(0..0, self.parameters()?);
        }
        Ok(data)
    }

    /// Waits for an event. Returns whether it announces output.
    fn next_event(&mut self) -> Result<bool, VideoError> {
        let Some(events) = &self.events else {
            return Ok(false);
        };
        // SAFETY: Waits on this encoder's own thread. The caller of the thread has a timeout.
        let kind = unsafe {
            let event = events.GetEvent(MF_EVENT_FLAG_NONE)?;
            event.GetStatus()?.ok()?;
            event.GetType()?
        };
        if kind == constant(METransformNeedInput.0) {
            self.wanted += 1;
        }
        Ok(kind == constant(METransformHaveOutput.0))
    }

    fn accept_output_type(&self) -> Result<(), VideoError> {
        // SAFETY: COM calls on live objects.
        unsafe {
            let kind = self.transform.GetOutputAvailableType(0, 0)?;
            self.transform.SetOutputType(0, &kind, 0)?;
        }
        Ok(())
    }

    /// Parameters every decoder needs first, for encoders that do not put them into the stream.
    fn parameters(&self) -> Result<Vec<u8>, VideoError> {
        // SAFETY: The buffer has the length the attribute reports.
        unsafe {
            let kind = self.transform.GetOutputCurrentType(0)?;
            let len = kind.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER)?;
            let mut header = vec![0; len as usize];
            kind.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut header, None)?;
            Ok(header)
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: Frees the driver's session. Nothing uses the transform afterwards.
        let _ = unsafe { self.activate.ShutdownObject() };
    }
}

fn black(settings: EncoderSettings) -> Vec<u8> {
    let pixels = usize::from(settings.width) * usize::from(settings.height);
    let mut nv12 = vec![128; pixels + pixels / 2];
    nv12[..pixels].fill(16);
    nv12
}

/// Type of the unit with the sequence parameters.
const PARAMETERS: u8 = 7;
/// Type of the units of a picture that does not need others.
const KEY_PICTURE: u8 = 5;

/// Whether Annex B `data` has a unit of this type.
fn has_unit(data: &[u8], kind: u8) -> bool {
    data.windows(4)
        .any(|bytes| bytes[..3] == [0, 0, 1] && bytes[3] & 0x1F == kind)
}

fn text(attributes: &IMFAttributes, key: &GUID) -> String {
    // SAFETY: The buffer has room for the reported length and the final zero.
    unsafe {
        let len = attributes.GetStringLength(key).unwrap_or(0) as usize;
        let mut wide = vec![0; len + 1];
        match attributes.GetString(key, &mut wide, None) {
            Ok(()) => String::from_utf16_lossy(&wide[..len]),
            Err(_) => "H.264".to_owned(),
        }
    }
}

pub(super) fn has_decoder() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(|| Decoder::open(false).is_ok())
}

/// Size and memory layout of decoded pictures.
#[derive(Debug, Clone, Copy, Default)]
struct Format {
    width: usize,
    height: usize,
    stride: usize,
}

pub(super) struct Decoder {
    api: &'static MediaFoundation,
    transform: IMFTransform,
    format: Format,
    hardware: bool,
    pictures: i64,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder")
            .field("format", &self.format)
            .field("hardware", &self.hardware)
            .finish_non_exhaustive()
    }
}

impl Decoder {
    pub(super) fn open(use_hardware: bool) -> Result<Self, VideoError> {
        let api = MediaFoundation::get()?;
        // SAFETY: COM calls on live objects in the documented order for decoders.
        unsafe {
            let transform: IMFTransform =
                CoCreateInstance(&CMSH264DecoderMFT, None, CLSCTX_INPROC_SERVER)?;
            let codec: ICodecAPI = transform.cast()?;
            configure(&codec, &CODECAPI_AVLowLatencyMode, &VARIANT::from(1u32));
            transform
                .GetAttributes()?
                .SetUINT32(&CODECAPI_AVLowLatencyMode, 1)?;
            let hardware = use_hardware && use_graphics_card(api, &transform).is_ok();

            let input = api.media_type()?;
            input.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
            input.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
            transform.SetInputType(0, &input, 0)?;
            let mut decoder = Self {
                api,
                transform,
                format: Format::default(),
                hardware,
                pictures: 0,
            };
            decoder.accept_output_type()?;
            decoder
                .transform
                .ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)?;
            Ok(decoder)
        }
    }

    pub(super) const fn is_hardware(&self) -> bool {
        self.hardware
    }

    /// Selects NV12 with the size the decoder found in the stream.
    fn accept_output_type(&mut self) -> Result<(), VideoError> {
        // SAFETY: COM calls on live objects. The loop ends with an error after the last type.
        unsafe {
            for index in 0.. {
                let kind = self.transform.GetOutputAvailableType(0, index)?;
                if kind.GetGUID(&MF_MT_SUBTYPE)? != MFVideoFormat_NV12 {
                    continue;
                }
                self.transform.SetOutputType(0, &kind, 0)?;
                let size = kind.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0);
                let width = usize::try_from(size >> 32).unwrap_or(0);
                let stride = kind.GetUINT32(&MF_MT_DEFAULT_STRIDE).unwrap_or(0) as usize;
                self.format = Format {
                    width,
                    height: usize::try_from(size & 0xFFFF_FFFF).unwrap_or(0),
                    stride: stride.max(width),
                };
                return Ok(());
            }
        }
        Err(VideoError::new("the decoder has no usable picture format"))
    }

    pub(super) fn decode(
        &mut self,
        data: &[u8],
        show: &mut dyn FnMut(Picture<'_>),
    ) -> Result<(), VideoError> {
        if data.is_empty() {
            return Ok(());
        }
        self.pictures += 1;
        let time = self.pictures * 10_000_000 / i64::from(FRAME_RATE);
        let sample = self.api.sample_with(data, time)?;
        // SAFETY: All output was taken after the last input, so the decoder accepts more.
        unsafe { self.transform.ProcessInput(0, &sample, 0)? };
        loop {
            let mut changed = false;
            match next_output(self.api, &self.transform, &mut changed)? {
                Some(sample) => self.show(&sample, show)?,
                None if changed => self.accept_output_type()?,
                None => return Ok(()),
            }
        }
    }

    fn show(
        &self,
        sample: &IMFSample,
        show: &mut dyn FnMut(Picture<'_>),
    ) -> Result<(), VideoError> {
        let Format {
            width,
            height,
            stride,
        } = self.format;
        let mut pass_on = |data: &[u8], stride: usize| {
            let luma_len = stride * height;
            if stride < width || data.len() < luma_len + luma_len / 2 {
                return Err(VideoError::new("decoded picture is too small"));
            }
            let (luma, chroma) = data.split_at(luma_len);
            show(Picture {
                width,
                height,
                stride,
                luma,
                chroma,
            });
            Ok(())
        };

        // SAFETY: `Lock2D` makes `stride * height * 3 / 2` bytes of an NV12 picture readable until
        // `Unlock2D`; for a texture they are copied from the graphics card.
        unsafe {
            let buffer = sample.GetBufferByIndex(0)?;
            if let Ok(buffer) = buffer.cast::<IMF2DBuffer>() {
                let (mut data, mut pitch) = (std::ptr::null_mut(), 0);
                buffer.Lock2D(&raw mut data, &raw mut pitch)?;
                let result = match usize::try_from(pitch) {
                    Ok(pitch) if !data.is_null() => pass_on(
                        std::slice::from_raw_parts(data, pitch * height * 3 / 2),
                        pitch,
                    ),
                    _ => Err(VideoError::new("decoded picture is upside down")),
                };
                buffer.Unlock2D()?;
                return result;
            }
        }
        with_bytes(sample, |data| pass_on(data, stride))?
    }
}

/// Makes `transform` decode on the graphics card.
fn use_graphics_card(api: &MediaFoundation, transform: &IMFTransform) -> Result<(), VideoError> {
    // SAFETY: COM calls on live objects. The transform keeps its own reference to the manager.
    unsafe {
        let attributes = transform.GetAttributes()?;
        if attributes.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) == 0 {
            return Err(VideoError::new("the decoder cannot use Direct3D 11"));
        }
        let mut device: Option<ID3D11Device> = None;
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            HMODULE::default(),
            D3D11_CREATE_DEVICE_VIDEO_SUPPORT | D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&raw mut device),
            None,
            None,
        )?;
        let device = device.ok_or_else(|| VideoError::new("no Direct3D 11 device"))?;
        // The decoder works on the device from its own threads.
        let _ = device
            .cast::<ID3D11Multithread>()?
            .SetMultithreadProtected(true);
        let manager = api.device_manager(&device)?;
        transform.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)?;
        Ok(())
    }
}
