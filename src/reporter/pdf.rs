//! PDF report generation
//!
//! Generate professional PDF reports using printpdf (0.13 API: pages are lists of operations).

use crate::types::{AnalysisResult, Result};
use printpdf::{
    BuiltinFont, Mm, Op, PdfDocument, PdfFontHandle, PdfPage, PdfSaveOptions, Point, Pt, TextItem,
};
use std::path::Path;

/// Adds one line of text at an absolute position (millimetres from the bottom-left corner).
pub(crate) fn push_text(
    ops: &mut Vec<Op>,
    text: &str,
    size: f32,
    x_mm: f32,
    y_mm: f32,
    bold: bool,
) {
    let font = if bold {
        BuiltinFont::HelveticaBold
    } else {
        BuiltinFont::Helvetica
    };
    ops.push(Op::StartTextSection);
    ops.push(Op::SetTextCursor {
        pos: Point::new(Mm(x_mm), Mm(y_mm)),
    });
    ops.push(Op::SetFont {
        font: PdfFontHandle::Builtin(font),
        size: Pt(size),
    });
    ops.push(Op::ShowText {
        items: vec![TextItem::Text(text.to_string())],
    });
    ops.push(Op::EndTextSection);
}

/// Builds an A4 document from the operations and writes it to `output_path`.
pub(crate) fn save_a4(title: &str, ops: Vec<Op>, output_path: &Path) -> Result<()> {
    let mut doc = PdfDocument::new(title);
    let page = PdfPage::new(Mm(210.0), Mm(297.0), ops);
    let mut warnings = Vec::new();
    let bytes = doc
        .with_pages(vec![page])
        .save(&PdfSaveOptions::default(), &mut warnings);
    std::fs::write(output_path, bytes)?;
    Ok(())
}

/// Generate PDF report and save to file
#[allow(clippy::too_many_lines)]
pub fn generate(results: &AnalysisResult, output_path: &Path) -> Result<()> {
    let mut ops = Vec::new();
    let normal_size = 10.0;

    // Title
    push_text(
        &mut ops,
        "ICOokForms Cookie Analysis Report",
        24.0,
        20.0,
        270.0,
        true,
    );

    // Metadata
    let mut y_pos = 260.0;
    push_text(
        &mut ops,
        &format!("Analysis ID: {}", results.id),
        normal_size,
        20.0,
        y_pos,
        false,
    );
    y_pos -= 5.0;
    push_text(
        &mut ops,
        &format!("Scan ID: {}", results.scan_id),
        normal_size,
        20.0,
        y_pos,
        false,
    );
    y_pos -= 5.0;
    push_text(
        &mut ops,
        &format!(
            "Date: {date}",
            date = results.analyzed_at.format("%Y-%m-%d %H:%M:%S UTC")
        ),
        normal_size,
        20.0,
        y_pos,
        false,
    );
    y_pos -= 10.0;

    // Scores section
    push_text(&mut ops, "Scores", 14.0, 20.0, y_pos, true);
    y_pos -= 7.0;
    for line in [
        format!("Risk Score: {score:.1}/100", score = results.risk_score),
        format!(
            "Compliance Score: {score:.1}/100",
            score = results.compliance_score
        ),
        format!(
            "Privacy Score: {score:.1}/100",
            score = results.privacy_score
        ),
    ] {
        push_text(&mut ops, &line, normal_size, 20.0, y_pos, false);
        y_pos -= 5.0;
    }
    y_pos -= 5.0;

    // Summary section
    push_text(&mut ops, "Summary", 14.0, 20.0, y_pos, true);
    y_pos -= 7.0;

    let summary_items = vec![
        format!("Total Cookies: {}", results.summary.total_cookies),
        format!("First-Party: {}", results.summary.first_party_cookies),
        format!("Third-Party: {}", results.summary.third_party_cookies),
        format!("Session Cookies: {}", results.summary.session_cookies),
        format!("Persistent Cookies: {}", results.summary.persistent_cookies),
        format!("Secure Cookies: {}", results.summary.secure_cookies),
        format!("HttpOnly Cookies: {}", results.summary.http_only_cookies),
        format!("SameSite Cookies: {}", results.summary.same_site_cookies),
        format!("Total Issues: {}", results.summary.total_issues),
    ];

    for item in summary_items {
        push_text(&mut ops, &item, normal_size, 20.0, y_pos, false);
        y_pos -= 5.0;
    }

    y_pos -= 5.0;

    // Issues section
    if !results.issues.is_empty() {
        push_text(
            &mut ops,
            &format!("Issues ({count})", count = results.issues.len()),
            14.0,
            20.0,
            y_pos,
            true,
        );
        y_pos -= 7.0;

        for (i, issue) in results.issues.iter().take(10).enumerate() {
            // Limit to first 10 issues to fit on page
            if y_pos < 30.0 {
                break; // Stop if we're too close to bottom
            }
            push_text(
                &mut ops,
                &format!(
                    "{num}. [{severity}] {title}",
                    num = i + 1,
                    severity = issue.severity,
                    title = truncate(&issue.title, 60)
                ),
                normal_size - 1.0,
                20.0,
                y_pos,
                false,
            );
            y_pos -= 4.0;
        }

        if results.issues.len() > 10 {
            push_text(
                &mut ops,
                &format!(
                    "... and {more} more issues",
                    more = results.issues.len() - 10
                ),
                normal_size - 1.0,
                20.0,
                y_pos,
                false,
            );
        }
    }

    // Footer
    push_text(
        &mut ops,
        "Generated by ICOokForms - The World's Reference Cookie Audit Software",
        8.0,
        20.0,
        15.0,
        false,
    );

    save_a4("ICOokForms Cookie Analysis Report", ops, output_path)
}

/// Truncate string to max length (in characters, safe for accented text)
fn truncate(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        s.to_string()
    } else {
        let kept: String = s.chars().take(max_len.saturating_sub(3)).collect();
        format!("{kept}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_truncate() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("this is a very long string", 10), "this is...");
        // Multi-byte characters must not panic
        assert_eq!(truncate("éééééééééééé", 5), "éé...");
    }

    #[test]
    fn test_generate_file() {
        let results = AnalysisResult::new("test-scan");
        let temp_file = NamedTempFile::new().unwrap();
        let result = generate(&results, temp_file.path());
        assert!(result.is_ok());

        // Verify file was created and is a PDF
        let bytes = std::fs::read(temp_file.path()).unwrap();
        assert!(bytes.starts_with(b"%PDF"));
    }
}
