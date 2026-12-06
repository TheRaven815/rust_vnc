//! On-screen ephemeral annotation & laser pointer overlay in framebuffer coordinates (P4.3.5).

use std::time::{Duration, Instant};

/// Active drawing tool for on-screen session annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnnotationTool {
    /// Annotation overlay inactive (mouse goes directly to remote desktop).
    #[default]
    Off,
    /// Opaque freehand pen.
    Pen,
    /// Semi-transparent highlighter marker.
    Highlighter,
    /// Straight directional arrow.
    Arrow,
    /// Temporary glowing laser pointer trail that fades out automatically.
    Laser,
}

/// One vector stroke stored in remote framebuffer pixel coordinates.
#[derive(Debug, Clone)]
pub struct AnnotationStroke {
    /// Tool used to draw this stroke.
    pub tool: AnnotationTool,
    /// Stroke RGBA color.
    pub color: egui::Color32,
    /// Base stroke width in logical pixels.
    pub width: f32,
    /// Points in framebuffer coordinate space `(fb_x, fb_y)`.
    pub points: Vec<(f32, f32)>,
    /// Timestamp of last update (used for laser trail fade-out).
    pub updated_at: Instant,
}

/// Per-session annotation state.
#[derive(Debug)]
pub struct AnnotationState {
    /// Currently selected drawing tool.
    pub tool: AnnotationTool,
    /// Active drawing color.
    pub color: egui::Color32,
    /// Active stroke thickness.
    pub thickness: f32,
    /// Completed and in-progress strokes.
    pub strokes: Vec<AnnotationStroke>,
    /// Whether the user is currently holding the left mouse button to draw.
    pub drawing: bool,
}

impl Default for AnnotationState {
    fn default() -> Self {
        Self {
            tool: AnnotationTool::Off,
            color: egui::Color32::from_rgb(255, 68, 68),
            thickness: 3.0,
            strokes: Vec::new(),
            drawing: false,
        }
    }
}

impl AnnotationState {
    /// Returns `true` when annotation captures pointer input instead of forwarding to VNC.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !matches!(self.tool, AnnotationTool::Off)
    }

    /// Starts a new stroke at framebuffer coordinate `(fb_x, fb_y)`.
    pub fn begin_stroke(&mut self, fb_x: f32, fb_y: f32) {
        if !self.is_active() {
            return;
        }
        self.drawing = true;
        let (color, width) = match self.tool {
            AnnotationTool::Highlighter => (
                egui::Color32::from_rgba_unmultiplied(
                    self.color.r(),
                    self.color.g(),
                    self.color.b(),
                    95,
                ),
                self.thickness * 4.0,
            ),
            AnnotationTool::Laser => (egui::Color32::from_rgb(255, 45, 85), 5.0),
            _ => (self.color, self.thickness),
        };
        self.strokes.push(AnnotationStroke {
            tool: self.tool,
            color,
            width,
            points: vec![(fb_x, fb_y)],
            updated_at: Instant::now(),
        });
    }

    /// Appends a point to the active stroke.
    pub fn extend_stroke(&mut self, fb_x: f32, fb_y: f32) {
        if !self.drawing {
            return;
        }
        if let Some(stroke) = self.strokes.last_mut() {
            if stroke.tool == AnnotationTool::Arrow {
                if stroke.points.len() >= 2 {
                    stroke.points[1] = (fb_x, fb_y);
                } else {
                    stroke.points.push((fb_x, fb_y));
                }
            } else {
                let append = stroke
                    .points
                    .last()
                    .is_none_or(|&(lx, ly)| (lx - fb_x).hypot(ly - fb_y) >= 1.5);
                if append {
                    stroke.points.push((fb_x, fb_y));
                }
            }
            stroke.updated_at = Instant::now();
        }
    }

    /// Finishes the current stroke.
    pub fn end_stroke(&mut self) {
        self.drawing = false;
    }

    /// Removes expired laser pointer trails (`> 1.5s`).
    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.strokes.retain(|s| {
            if s.tool == AnnotationTool::Laser {
                now.saturating_duration_since(s.updated_at) < Duration::from_millis(1500)
            } else {
                true
            }
        });
    }

    /// Undoes the most recent stroke.
    pub fn undo(&mut self) {
        let _ = self.strokes.pop();
    }

    /// Clears all annotations.
    pub fn clear(&mut self) {
        self.strokes.clear();
        self.drawing = false;
    }

    /// Renders all strokes onto `painter`, mapping framebuffer coordinates inside `crop_rect`
    /// onto `viewport_rect`.
    pub fn paint(
        &self,
        painter: &egui::Painter,
        viewport_rect: egui::Rect,
        crop_origin: (f32, f32),
        crop_size: (f32, f32),
    ) {
        if crop_size.0 <= 0.0 || crop_size.1 <= 0.0 {
            return;
        }
        let map_pt = |fx: f32, fy: f32| -> egui::Pos2 {
            let u = (fx - crop_origin.0) / crop_size.0;
            let v = (fy - crop_origin.1) / crop_size.1;
            egui::pos2(
                viewport_rect.left() + u * viewport_rect.width(),
                viewport_rect.top() + v * viewport_rect.height(),
            )
        };

        let now = Instant::now();
        for stroke in &self.strokes {
            if stroke.points.is_empty() {
                continue;
            }
            let color = if stroke.tool == AnnotationTool::Laser {
                let age = now
                    .saturating_duration_since(stroke.updated_at)
                    .as_secs_f32();
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let alpha = ((1.0 - age / 1.5).clamp(0.0, 1.0) * 255.0) as u8;
                egui::Color32::from_rgba_unmultiplied(
                    stroke.color.r(),
                    stroke.color.g(),
                    stroke.color.b(),
                    alpha,
                )
            } else {
                stroke.color
            };

            let mapped: Vec<egui::Pos2> =
                stroke.points.iter().map(|&(x, y)| map_pt(x, y)).collect();
            if stroke.tool == AnnotationTool::Arrow && mapped.len() >= 2 {
                let start = mapped[0];
                let end = mapped[1];
                let egui_stroke = egui::Stroke::new(stroke.width, color);
                painter.line_segment([start, end], egui_stroke);
                let dir = end - start;
                let len = dir.length();
                if len > 4.0 {
                    let unit = dir / len;
                    let perp = egui::vec2(-unit.y, unit.x);
                    let head = 14.0;
                    let left = end - unit * head + perp * (head * 0.55);
                    let right = end - unit * head - perp * (head * 0.55);
                    painter.line_segment([end, left], egui_stroke);
                    painter.line_segment([end, right], egui_stroke);
                }
            } else if mapped.len() >= 2 {
                painter.add(egui::Shape::line(
                    mapped,
                    egui::Stroke::new(stroke.width, color),
                ));
            } else {
                painter.circle_filled(mapped[0], stroke.width * 0.6, color);
            }
        }
    }
}
