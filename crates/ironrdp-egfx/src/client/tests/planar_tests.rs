use super::{TestHandler, end_frame, start_frame};
use crate::client::{GraphicsPipelineClient, NativePictureCodec};
use crate::decode::{DecoderResult, PackedDesktop};
use crate::pdu::{
    CacheToSurfacePdu, Codec1Type, CreateSurfacePdu, GfxPdu, MapSurfaceToOutputPdu, PixelFormat, Point,
    ResetGraphicsPdu, SurfaceToCachePdu, WireToSurface1Pdu,
};
use ironrdp_pdu::geometry::ExclusiveRectangle;

const RED: [u8; 4] = [150, 0, 0, 255];
const GREEN: [u8; 4] = [0, 120, 0, 255];

#[derive(Default)]
struct TestBackend {
    working: Vec<u8>,
    committed: Option<Vec<u8>>,
    pressure: bool,
}

impl PackedDesktop for TestBackend {
    fn begin(&mut self, _width: u16, _height: u16, rgba: &[u8]) -> DecoderResult<bool> {
        self.working = rgba.to_vec();
        Ok(true)
    }

    fn paint_planar(&mut self, destination: &ExclusiveRectangle, stream: &[u8]) -> DecoderResult<bool> {
        let [0x20, r, g, b] = stream else { return Ok(false) };
        let offset = 4 * usize::from(destination.left);
        self.working[offset..offset + 4].copy_from_slice(&[*r, *g, *b, 255]);
        Ok(true)
    }

    fn paint_bgrx(&mut self, destination: &ExclusiveRectangle, pixels: &[u8]) -> DecoderResult<bool> {
        let [b, g, r, _] = pixels else { return Ok(false) };
        let offset = 4 * usize::from(destination.left);
        self.working[offset..offset + 4].copy_from_slice(&[*r, *g, *b, 255]);
        Ok(true)
    }

    fn complete(&mut self) -> DecoderResult<Option<Box<dyn core::any::Any + Send>>> {
        self.committed = Some(self.working.clone());
        Ok((!self.pressure).then(|| Box::new(self.working.clone()) as Box<dyn core::any::Any + Send>))
    }

    fn working_rgba(&mut self) -> DecoderResult<Vec<u8>> {
        Ok(self.working.clone())
    }

    fn take_committed_rgba(&mut self) -> DecoderResult<Option<(u16, u16, Vec<u8>)>> {
        Ok(self.committed.take().map(|pixels| (3, 1, pixels)))
    }

    fn reset(&mut self) {
        self.working.clear();
        self.committed = None;
    }
}

fn region(left: u16) -> ExclusiveRectangle {
    ExclusiveRectangle {
        left,
        top: 0,
        right: left + 1,
        bottom: 1,
    }
}

fn new_desktop(pressure: bool) -> GraphicsPipelineClient {
    let mut client =
        GraphicsPipelineClient::new(Box::new(TestHandler), None).with_packed_desktop(Box::new(TestBackend {
            pressure,
            ..TestBackend::default()
        }));
    reset(&mut client, 3);
    client
        .handle_pdu(GfxPdu::CreateSurface(CreateSurfacePdu {
            surface_id: 1,
            width: 3,
            height: 1,
            pixel_format: PixelFormat::XRgb,
        }))
        .unwrap();
    client
        .handle_pdu(GfxPdu::MapSurfaceToOutput(MapSurfaceToOutputPdu {
            surface_id: 1,
            output_origin_x: 0,
            output_origin_y: 0,
        }))
        .unwrap();
    client
}

fn reset(client: &mut GraphicsPipelineClient, width: u32) {
    client
        .handle_pdu(GfxPdu::ResetGraphics(ResetGraphicsPdu {
            width,
            height: 1,
            monitors: vec![],
        }))
        .unwrap();
}

fn draw(client: &mut GraphicsPipelineClient, x: u16, colour: [u8; 4]) {
    client
        .handle_pdu(GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id: 1,
            codec_id: Codec1Type::Planar,
            pixel_format: PixelFormat::XRgb,
            destination_rectangle: region(x),
            bitmap_data: vec![0x20, colour[0], colour[1], colour[2]],
        }))
        .unwrap();
}

fn commit_red(client: &mut GraphicsPipelineClient) {
    start_frame(client, 7);
    draw(client, 0, RED);
    assert!(client.take_completed_native_picture().is_none());
    assert!(client.drain_output().is_empty());
    end_frame(client, 7);
    let first = client.take_completed_native_picture().unwrap();
    assert_eq!(first.frame_id, Some(7));
    let snapshot = first.buffer.downcast::<Vec<u8>>().unwrap();
    assert_eq!(&snapshot[..4], &RED);
}

#[test]
// oracle: spec MS-RDPEGFX §3.3.5.1 and §3.3.5.12; the second opaque paint wins at the same pixel.
fn raw_bgrx_and_planar_share_one_ordered_commit() {
    let mut client = new_desktop(false);
    start_frame(&mut client, 7);
    draw(&mut client, 0, RED);
    client
        .handle_pdu(GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id: 1,
            codec_id: Codec1Type::Uncompressed,
            pixel_format: PixelFormat::XRgb,
            destination_rectangle: region(0),
            bitmap_data: vec![0, 120, 0, 7],
        }))
        .unwrap();
    end_frame(&mut client, 7);
    let frame = client.take_completed_native_picture().unwrap();
    assert_eq!(frame.codec, NativePictureCodec::PlanarAndUncompressed);
    assert_eq!(&frame.buffer.downcast::<Vec<u8>>().unwrap()[..4], &GREEN);
    assert!(client.drain_output().is_empty());
}

#[test]
// oracle: spec MS-RDPEGFX §3.3.5.1; one new destination pixel after an earlier completed frame.
fn native_snapshot_has_the_protocol_damage_for_this_frame() {
    let mut client = new_desktop(false);
    commit_red(&mut client);
    start_frame(&mut client, 8);
    draw(&mut client, 1, GREEN);
    end_frame(&mut client, 8);
    let frame = client.take_completed_native_picture().unwrap();
    assert_eq!(frame.damage, [region(1)]);
    assert_eq!(&frame.buffer.downcast::<Vec<u8>>().unwrap()[..8], [RED, GREEN].concat());
}

#[test]
// oracle: spec MS-RDPEGFX §3.3.5.12; the open graphics frame has no published pixels.
fn classic_draw_takes_completed_native_base_while_open_planar_frame_stays_separate() {
    let mut client = new_desktop(false);
    commit_red(&mut client);
    start_frame(&mut client, 8);
    draw(&mut client, 1, GREEN);
    let (_, base) = client.take_native_desktop_base().unwrap().unwrap();
    assert_eq!(base, [150, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(client.drain_output().is_empty());
    end_frame(&mut client, 8);
    let updates = client.drain_output();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].region, region(1));
    assert_eq!(updates[0].data, GREEN);
}

#[test]
// Oracle: the caller received red but did not take the later completed picture containing green.
fn undelivered_commit_requires_a_complete_base_at_classic_handoff() {
    let mut client = new_desktop(false);
    commit_red(&mut client);
    assert!(client.native_base_delivered());
    start_frame(&mut client, 8);
    draw(&mut client, 1, GREEN);
    end_frame(&mut client, 8);
    assert!(!client.native_base_delivered());
    let (_, base) = client.take_native_desktop_base().unwrap().unwrap();
    assert_eq!(&base[..8], [RED, GREEN].concat());
}

#[test]
// oracle: spec MS-RDPEGFX §3.3.5.6 and §3.3.5.7; cache copies see all preceding surface writes.
fn cache_read_and_paste_see_open_planar_writes_before_frame_commit() {
    let mut client = new_desktop(false);
    commit_red(&mut client);
    start_frame(&mut client, 8);
    draw(&mut client, 1, GREEN);
    client
        .handle_pdu(GfxPdu::SurfaceToCache(SurfaceToCachePdu {
            surface_id: 1,
            cache_key: 4242,
            cache_slot: 0,
            source_rectangle: region(1),
        }))
        .unwrap();
    client
        .handle_pdu(GfxPdu::CacheToSurface(CacheToSurfacePdu {
            cache_slot: 0,
            surface_id: 1,
            destination_points: vec![Point { x: 2, y: 0 }],
        }))
        .unwrap();
    assert!(client.drain_output().is_empty());
    end_frame(&mut client, 8);
    let (_, base) = client.take_ordinary_graphics_base().unwrap().unwrap();
    assert_eq!(&base[..4], &RED);
    let updates = client.drain_output();
    assert_eq!(updates.len(), 2);
    assert_eq!(
        (updates[0].region.clone(), updates[0].data.as_slice()),
        (region(1), GREEN.as_slice())
    );
    assert_eq!(
        (updates[1].region.clone(), updates[1].data.as_slice()),
        (region(2), GREEN.as_slice())
    );
}

#[test]
// oracle: spec MS-RDPEGFX §3.3.5.14; reset discards all prior surface pixels and queued damage.
fn reset_drops_committed_and_uncommitted_planar_pixels() {
    let mut client = new_desktop(false);
    commit_red(&mut client);
    start_frame(&mut client, 8);
    draw(&mut client, 1, GREEN);
    reset(&mut client, 2);
    assert_eq!(client.take_output_reset(), Some((2, 1)));
    assert_eq!(client.take_native_desktop_base().unwrap(), None);
    assert!(client.take_completed_native_picture().is_none());
    assert!(client.drain_output().is_empty());
}

#[test]
// oracle: spec MS-RDPEGFX §3.3.5.12; the frame with both chosen edits is committed as a single desktop.
fn snapshot_pressure_hands_back_the_complete_frame() {
    let mut client = new_desktop(true);
    start_frame(&mut client, 7);
    draw(&mut client, 0, RED);
    draw(&mut client, 1, GREEN);
    end_frame(&mut client, 7);
    assert!(client.take_completed_native_picture().is_none());
    assert_eq!(client.take_ordinary_graphics_base().unwrap(), None);
    let updates = client.drain_output();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].data, [150, 0, 0, 255, 0, 120, 0, 255, 0, 0, 0, 0]);
}
