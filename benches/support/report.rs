//! Plain-text report formatting shared by the benchmarks.

use std::time::Duration;

/// A duration in the largest unit that keeps it at or above one.
pub fn human(time: Duration) -> String {
    let nanos = time.as_nanos();
    let (scale, unit) = match nanos {
        0..1_000 => return format!("{nanos} ns"),
        1_000..1_000_000 => (1e3, "µs"),
        1_000_000..1_000_000_000 => (1e6, "ms"),
        _ => (1e9, "s"),
    };
    format!("{:.1} {unit}", time.as_secs_f64() * 1e9 / scale)
}

/// Print rows under a header, first column left-aligned and the rest right-aligned.
pub fn table(header: &[&str], rows: &[Vec<String>]) {
    let width = |column: usize| {
        rows.iter()
            .filter_map(|row| row.get(column))
            .map(|cell| cell.chars().count())
            .chain([header[column].chars().count()])
            .max()
            .unwrap_or(0)
    };
    let widths: Vec<usize> = (0..header.len()).map(width).collect();
    let print = |cells: &[&str]| {
        let mut line = format!("  {:<1$}", cells[0], widths[0]);
        for (cell, &width) in cells.iter().zip(&widths).skip(1) {
            line.push_str(&format!("   {cell:>width$}"));
        }
        println!("{}", line.trim_end());
    };
    print(header);
    println!(
        "  {}",
        "─".repeat(widths.iter().sum::<usize>() + 3 * (widths.len() - 1))
    );
    for row in rows {
        print(&row.iter().map(String::as_str).collect::<Vec<_>>());
    }
}
