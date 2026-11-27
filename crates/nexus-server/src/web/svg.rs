use super::feeds::xml;
use std::fmt::Write;

pub(super) fn bars(label: &'static str, values: &[(&'static str, u64)]) -> String {
    let height = 26 * values.len() + 26;
    let label = xml(label);
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 565 {height}\" role=\"img\" aria-label=\"{label}"
    );
    let max = values.iter().map(|(_, n)| *n).max().unwrap_or(0);
    if max == 0 {
        out.push_str(": no published observations\"><text x=\"12\" y=\"22\">No published observations</text></svg>");
        return out;
    }
    for (name, value) in values {
        write!(out, "; {}: {value}", xml(name)).unwrap();
    }
    out.push_str("\">");
    writeln!(out, "<path class=\"axis\" d=\"M200 5V{}\"/>", height - 14).unwrap();
    for (i, (name, value)) in values.iter().enumerate() {
        let name = xml(name);
        let y = 18 + i * 26;
        let width = (220 * u128::from(*value) / u128::from(max)) as u64;
        writeln!(out, "<text x=\"10\" y=\"{y}\">{name}</text><path class=\"bar\" d=\"M200 {}h{width}\"/><circle class=\"point\" cx=\"{}\" cy=\"{}\" r=\"3\"/><text x=\"430\" y=\"{y}\">{value}</text>",
            y - 4, 200 + width, y - 4).unwrap();
    }
    out.push_str("</svg>");
    out
}

#[cfg(test)]
mod tests {
    use super::bars;

    #[test]
    fn bar_labels_are_xml_escaped() {
        let plot = bars("Plot &<>\"", &[("Bar &<>\"", 1)]);
        assert!(
            plot.contains("aria-label=\"Plot &amp;&lt;&gt;&quot;; Bar &amp;&lt;&gt;&quot;: 1\"")
        );
        assert!(plot.contains(">Bar &amp;&lt;&gt;&quot;</text>"));
    }
}
