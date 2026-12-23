import sys
src = open(sys.argv[1]).read()
def one(a, b):
    assert src.count(a) == 1, (src.count(a), a)
    return src.replace(a, b)
mutants = {
 "m1_query_passes": one('const FINALS: &[u8] = b"mABCDEFGHfJK";', 'const FINALS: &[u8] = b"mABCDEFGHfJKn";'),
 "m2_other_c1_pass": one('        0x80..=0x9F => State::Text,\n', ''),
 "m3_any_private_mode": one("return matches!(last, b'h' | b'l') && body == PRIVATE;", "return matches!(last, b'h' | b'l');"),
 "m4_any_two_byte_escape": one("            _ => State::Text,\n        },\n        State::Csi", "            other => { out.push(&[ESC, other]); State::Text }\n        },\n        State::Csi"),
 "m5_bel_passes": one("b'\\t' | b'\\n' | b'\\r' | 0x08 | 0x20..=0x7E => {", "b'\\t' | b'\\n' | b'\\r' | 0x07 | 0x08 | 0x20..=0x7E => {"),
 "m6_intermediates_pass": one(".all(|byte| byte.is_ascii_digit() || *byte == b';')", ".all(|byte| byte.is_ascii_digit() || *byte == b';' || *byte == b' ')"),
}
for name, text in mutants.items():
    open(name + ".rs", "w").write(text)
    print(name)
