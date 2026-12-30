"""Supply the current byte input and path result types to the older public fixtures."""
from pathlib import Path
import runpy

prior = runpy.run_path(str(Path(__file__).parent.parent / "AUD-091" / "controls.py"))
main = prior["main"]
old_source = prior["source"]


def typed_source():
    text = old_source()
    if text.count('assert_eq!(group_in("') != 3 or text.count('Some("one")') != 1:
        raise ValueError("The membership fixtures changed")
    return text.replace('assert_eq!(group_in("', 'assert_eq!(group_in(b"').replace(
        'Some("one")', 'Some(std::path::Path::new("one"))')


main.__globals__["source"] = typed_source
main()
