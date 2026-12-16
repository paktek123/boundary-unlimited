# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT

"""MkDocs hook that keeps the design documents (docs/rfc) off the site.

The feature pages link to their design document. The RFCs are not published, so
this hook removes those links when a page is built. The markdown files are not
changed, so the links still work when reading the repository on GitHub.

The hook fails closed: if a reference to docs/rfc is still in a page after the
rewrites, the build stops instead of publishing a dead or revealing link.
"""

import re

# "Design: [docs/rfc/x.md](rfc/x.md)." at the end of a tracking line.
_DESIGN_SENTENCE = re.compile(r" Design: \[[^\]]*\]\((?:\.\./)?rfc/[^)]*\)\.")
# "(see `docs/rfc/x.md`)" inside a sentence.
_SEE_REFERENCE = re.compile(r" \(see `docs/rfc/[^`]+`\)")
# Any other markdown link to an RFC.
_LINK = re.compile(r"\[[^\]]*\]\((?:\.\./)?rfc/[^)]*\)")
# Anything that still names the rfc folder.
_LEFTOVER = re.compile(r"rfc/")


def on_page_markdown(markdown, page, config, files):
    markdown = _DESIGN_SENTENCE.sub("", markdown)
    markdown = _SEE_REFERENCE.sub("", markdown)
    markdown = _LINK.sub("a design document that is not published on this site", markdown)
    if _LEFTOVER.search(markdown):
        raise ValueError(
            "docs page %r still references rfc/ after stripping; "
            "the design documents must not be published" % page.file.src_path
        )
    return markdown
