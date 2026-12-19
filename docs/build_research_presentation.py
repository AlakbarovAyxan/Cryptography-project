"""Build the local MTC Lab research deck using editable OOXML text and shapes.

Benchmark plots are embedded as PNGs from the saved 30-repetition run. This
small fallback builder uses only Python's standard library because the
presentation authoring runtime is unavailable in this environment.
"""

# XML package-part literals are intentionally kept intact and exceed line-length rules.
# ruff: noqa: E501

from __future__ import annotations

import html
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "data/benchmarks/run-20261218T161225Z-68b22eb8/graphs"
OUTPUT = ROOT / "docs/mtc-lab-research-presentation.pptx"
EMU = 914400
SW, SH = 13.333333 * EMU, 7.5 * EMU
NAVY, WHITE, MUTED, TEAL, PANEL = "0B1628", "F8FAFC", "CBD5E1", "2DD4BF", "14233A"
NS_A = "http://schemas.openxmlformats.org/drawingml/2006/main"
NS_P = "http://schemas.openxmlformats.org/presentationml/2006/main"
NS_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
ET.register_namespace("a", NS_A)
ET.register_namespace("p", NS_P)
ET.register_namespace("r", NS_R)


def esc(text: str) -> str:
    return html.escape(text, quote=False)


def shape_text(
    ident: int,
    name: str,
    text: str,
    x: int,
    y: int,
    w: int,
    h: int,
    *,
    size: int = 20,
    color: str = WHITE,
    bold: bool = False,
    fill: str | None = None,
) -> str:
    lines = text.split("\n")
    runs = []
    for line in lines:
        safe = esc(line)
        runs.append(
            f'<a:p><a:pPr/><a:r><a:rPr lang="en-US" sz="{size * 100}" b="{int(bold)}">'
            f'<a:solidFill><a:srgbClr val="{color}"/></a:solidFill>'
            '<a:latin typeface="Aptos"/></a:rPr>'
            f'<a:t xml:space="preserve">{safe}</a:t></a:r><a:endParaRPr lang="en-US" sz="{size * 100}"/></a:p>'
        )
    fill_xml = f'<a:solidFill><a:srgbClr val="{fill}"/></a:solidFill>' if fill else "<a:noFill/>"
    return (
        f'<p:sp><p:nvSpPr><p:cNvPr id="{ident}" name="{esc(name)}"/><p:cNvSpPr txBox="1"/>'
        '<p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="%d" y="%d"/><a:ext cx="%d" cy="%d"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>%s<a:ln><a:noFill/></a:ln></p:spPr>'
        '<p:txBody><a:bodyPr wrap="square" anchor="t" lIns="91440" tIns="45720" rIns="45720" bIns="45720"/>'
        "<a:lstStyle/>%s</p:txBody></p:sp>" % (x, y, w, h, fill_xml, "".join(runs))
    )


def rect(ident: int, x: int, y: int, w: int, h: int, fill: str, radius: bool = False) -> str:
    geom = "roundRect" if radius else "rect"
    return (
        f'<p:sp><p:nvSpPr><p:cNvPr id="{ident}" name="Panel {ident}"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>'
        f'<p:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{w}" cy="{h}"/></a:xfrm>'
        f'<a:prstGeom prst="{geom}"><a:avLst/></a:prstGeom><a:solidFill><a:srgbClr val="{fill}"/>'
        "</a:solidFill><a:ln><a:noFill/></a:ln></p:spPr></p:sp>"
    )


def picture(ident: int, rel_id: str, x: int, y: int, w: int, h: int) -> str:
    return (
        f'<p:pic><p:nvPicPr><p:cNvPr id="{ident}" name="Benchmark figure {ident}"/>'
        '<p:cNvPicPr><a:picLocks noChangeAspect="1"/></p:cNvPicPr><p:nvPr/></p:nvPicPr>'
        f'<p:blipFill><a:blip r:embed="{rel_id}"/><a:stretch><a:fillRect/></a:stretch></p:blipFill>'
        f'<p:spPr><a:xfrm><a:off x="{x}" y="{y}"/><a:ext cx="{w}" cy="{h}"/></a:xfrm>'
        '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom><a:ln><a:noFill/></a:ln></p:spPr></p:pic>'
    )


def slide_xml(shapes: str) -> bytes:
    xml = (
        f'<p:sld xmlns:a="{NS_A}" xmlns:r="{NS_R}" xmlns:p="{NS_P}" '
        'showMasterSp="0"><p:cSld><p:bg><p:bgPr><a:solidFill><a:srgbClr val="'
        f'{NAVY}"/></a:solidFill><a:effectLst/></p:bgPr></p:bg><p:spTree>'
        '<p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
        '<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/>'
        '<a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr>'
        f"{shapes}</p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sld>"
    )
    return xml.encode("utf-8")


def make_slide(
    number: int,
    title: str,
    body: str,
    *,
    image: str | None = None,
    source: str = "MTC Lab benchmark run 20261218T161225Z-68b22eb8",
) -> tuple[bytes, dict[str, str]]:
    chunks = [
        rect(2, 0, 0, 12_192_000, 76_200, TEAL),
        shape_text(
            3, "Slide title", title, 620_000, 360_000, 10_900_000, 830_000, size=28, bold=True
        ),
    ]
    image_rels: dict[str, str] = {}
    if image:
        img = RUN / image
        chunks.extend(
            [
                rect(4, 540_000, 1_420_000, 5_000_000, 4_520_000, PANEL, True),
                shape_text(
                    5,
                    "Key findings",
                    body,
                    650_000,
                    1_570_000,
                    4_650_000,
                    4_100_000,
                    size=18,
                    color=MUTED,
                ),
                picture(6, "rId2", 5_800_000, 1_440_000, 5_820_000, 3_900_000),
            ]
        )
        image_rels["rId2"] = str(img)
    else:
        chunks.extend(
            [
                rect(4, 540_000, 1_420_000, 11_080_000, 4_600_000, PANEL, True),
                shape_text(
                    5,
                    "Main content",
                    body,
                    800_000,
                    1_700_000,
                    10_400_000,
                    4_100_000,
                    size=20,
                    color=MUTED,
                ),
            ]
        )
    chunks.append(
        shape_text(
            7,
            "Source and slide number",
            f"{source}    •    {number}/12",
            650_000,
            6_450_000,
            10_800_000,
            350_000,
            size=10,
            color="8DA2BC",
        )
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>'
    )
    for rel_id, path in image_rels.items():
        rels += (
            f'<Relationship Id="{rel_id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" '
            f'Target="../media/{Path(path).name}"/>'
        )
    rels += "</Relationships>"
    return slide_xml("".join(chunks)), {
        "rels": rels,
        **{Path(p).name: p for p in image_rels.values()},
    }


SLIDES = [
    (
        "Performance and Authentication Overhead of Merkle Tree Certificates",
        "ECDSA P-256, ML-DSA-44, and landmark-relative verification\n\nMTC Lab\nMaster's course project\n18 December 2026",
        None,
    ),
    (
        "Why measure authentication overhead?",
        "Post-quantum signatures increase key and signature sizes.\n\nMerkle inclusion proofs can keep membership evidence compact.\n\nComplete authentication also carries signed views, proofs, and trust material.\n\nQuestion: what is included in each payload count?",
        None,
    ),
    (
        "Research questions",
        "RQ1  How do signature sizes and complete prototype payloads compare?\n\nRQ2  How do proof size and operation time change with tree size?\n\nRQ3  How does landmark setup reuse affect verification and payload?\n\nRQ4  Which tested tampering and trust failures are rejected?",
        None,
    ),
    (
        "What does an MTC proof establish?",
        "Entry data → leaf hash → inclusion path → Merkle root\n\nA CA-signed checkpoint and witness cosignature authenticate the tree view under configured trust.\n\nAn inclusion proof alone does not authenticate the CA or uniquely authenticate tree size.\n\nReference: IETF draft-ietf-plants-merkle-tree-certs-09, 2026; RFC 9162.",
        None,
    ),
    (
        "Prototype architecture",
        "Streamlit pages\n       ↓\nApplication orchestration and session state\n       ↓\nCrypto providers | CA models and checkpoints | Merkle tree\n       ↓\nStandalone verifier | Trusted subtree store | Landmark verifier\n\nCA and witness use distinct keys, but run in one process. State is in memory.\n\nNot a full X.509 certificate-chain implementation.",
        None,
    ),
    (
        "Two MTC verification paths",
        "Standalone bundle\nEntry + inclusion and consistency proofs + signed subtree/checkpoint + trust configuration.\n\nLandmark-relative\nEntry + inclusion proof references locally trusted, active subtree state. No per-certificate signature; setup is provisioned and counted separately.\n\nBoth use educational JSON encodings, not official IETF wire formats.",
        None,
    ),
    (
        "Experimental method",
        "Run ID: 20261218T161225Z-68b22eb8\n\n30 measured repetitions; 5 separate warm-ups\nTree sizes: 100, 1,000, 10,000\nLandmark reuse: 1, 10, 100\n\nOne Windows 11 / CPython 3.15 host. Median and nearest-rank p95. No significance testing.\n\nDirect signature envelopes exclude X.509 chains.",
        None,
    ),
    (
        "Payload size depends on the authentication boundary",
        "At 10,000 leaves (bytes):\n\nECDSA direct envelope       386\nML-DSA direct envelope    5,166\nStandalone MTC bundle     11,498\nLandmark plus setup        8,093\n\nMTC totals include proof and trust structures; direct envelopes do not include certificate chains. These are not like-for-like certificate payloads.",
        "complete_payload_sizes.png",
    ),
    (
        "Proofs stay compact; this implementation does more work",
        "At 100 / 1,000 / 10,000 leaves:\nProof bytes: 224 / 320 / 448\n\nAt 10,000 leaves, generation = 19.9 ms and verification = 20.9 ms median. Recursive subtree hashing drives runtime; logarithmic proof length does not imply this code path has logarithmic runtime.",
        "proof_generation_times.png",
    ),
    (
        "Landmark setup amortizes across uses",
        "10,000-leaf verification median:\nCold 267.1 µs; warm 101.5 µs\n\nModeled at 100 reuses:\n102.9 µs per authentication\n1,254 bytes per authentication\n\nModel: setup/reuse count + warm cost. Not a batch throughput measurement; assumes trusted setup is available.",
        "landmark_cold_warm_times.png",
    ),
    (
        "Security tests reject the exercised attacks",
        "Tested: entry/proof/checkpoint/signature tampering; malformed JSON/base64; invalid hashes; unknown trust and quorum; stale landmarks; 8 MiB upload boundary; UI error handling; session isolation.\n\nGeneric Merkle root does not uniquely bind tree size. Higher-level verifier binds proof dimensions to signed subtree/checkpoint.\n\nTests are not a proof or production audit.",
        None,
    ),
    (
        "Conclusions and next steps",
        "Compact Merkle paths; larger ML-DSA direct envelope in this setup; landmark reuse shifts setup cost across authentications.\n\nCurrent Python tree proof operations are the clearest performance bottleneck.\n\nNext: optimize tree hashing, compare standards-aligned encodings, repeat across hosts, add uncertainty analysis, deploy an independent witness, and review durable trust provisioning.\n\nNo production-readiness or full draft-conformance claim.",
        None,
    ),
]


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    content_types = [
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
        '<Default Extension="xml" ContentType="application/xml"/>',
        '<Default Extension="png" ContentType="image/png"/>',
        '<Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>',
        '<Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>',
        '<Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>',
    ]
    for i in range(1, len(SLIDES) + 1):
        content_types.append(
            f'<Override PartName="/ppt/slides/slide{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>'
        )
    parts: dict[str, bytes] = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            + "".join(content_types)
            + "</Types>"
        ).encode(),
        "_rels/.rels": b'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>',
        "ppt/presentation.xml": (
            f'<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:a="{NS_A}" xmlns:r="{NS_R}" xmlns:p="{NS_P}"><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:sldIdLst>'
            + "".join(f'<p:sldId id="{255 + i}" r:id="rId{i + 1}"/>' for i in range(len(SLIDES)))
            + f'</p:sldIdLst><p:sldSz cx="{int(SW)}" cy="{int(SH)}" type="screen16x9"/><p:notesSz cx="{int(SH)}" cy="{int(SW)}"/><p:defaultTextStyle/></p:presentation>'
        ).encode(),
        "ppt/_rels/presentation.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>'
            + "".join(
                f'<Relationship Id="rId{i + 2}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{i + 1}.xml"/>'
                for i in range(len(SLIDES))
            )
            + "</Relationships>"
        ).encode(),
        "ppt/slideMasters/slideMaster1.xml": (
            f'<?xml version="1.0" encoding="UTF-8"?><p:sldMaster xmlns:a="{NS_A}" xmlns:r="{NS_R}" xmlns:p="{NS_P}"><p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr></p:spTree></p:cSld><p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/><p:sldLayoutIdLst><p:sldLayoutId id="1" r:id="rId1"/></p:sldLayoutIdLst></p:sldMaster>'
        ).encode(),
        "ppt/slideMasters/_rels/slideMaster1.xml.rels": b'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/></Relationships>',
        "ppt/slideLayouts/slideLayout1.xml": (
            f'<?xml version="1.0" encoding="UTF-8"?><p:sldLayout xmlns:a="{NS_A}" xmlns:r="{NS_R}" xmlns:p="{NS_P}" type="blank" preserve="1"><p:cSld name="Blank"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="0" cy="0"/><a:chOff x="0" y="0"/><a:chExt cx="0" cy="0"/></a:xfrm></p:grpSpPr></p:spTree></p:cSld><p:clrMapOvr><a:masterClrMapping/></p:clrMapOvr></p:sldLayout>'
        ).encode(),
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels": b'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/></Relationships>',
        "ppt/theme/theme1.xml": (
            f'<?xml version="1.0" encoding="UTF-8"?><a:theme xmlns:a="{NS_A}" name="MTC Lab"><a:themeElements><a:clrScheme name="MTC"><a:dk1><a:srgbClr val="{NAVY}"/></a:dk1><a:lt1><a:srgbClr val="{WHITE}"/></a:lt1><a:dk2><a:srgbClr val="14233A"/></a:dk2><a:lt2><a:srgbClr val="CBD5E1"/></a:lt2><a:accent1><a:srgbClr val="{TEAL}"/></a:accent1><a:accent2><a:srgbClr val="276FBF"/></a:accent2><a:accent3><a:srgbClr val="F28E2B"/></a:accent3><a:accent4><a:srgbClr val="2E8B57"/></a:accent4><a:accent5><a:srgbClr val="B23A48"/></a:accent5><a:accent6><a:srgbClr val="7562A8"/></a:accent6><a:hlink><a:srgbClr val="0563C1"/></a:hlink><a:folHlink><a:srgbClr val="954F72"/></a:folHlink></a:clrScheme><a:fontScheme name="Aptos"><a:majorFont><a:latin typeface="Aptos Display"/></a:majorFont><a:minorFont><a:latin typeface="Aptos"/></a:minorFont></a:fontScheme><a:fmtScheme name="Office"><a:fillStyleLst/><a:lnStyleLst/><a:effectStyleLst/><a:bgFillStyleLst/></a:fmtScheme></a:themeElements></a:theme>'
        ).encode(),
    }
    media_seen: set[str] = set()
    for i, (title, body, image) in enumerate(SLIDES, 1):
        source = (
            "IETF draft-09; RFC 9162" if i in (4, 6) else "MTC Lab run 20261218T161225Z-68b22eb8"
        )
        slide, info = make_slide(i, title, body, image=image, source=source)
        parts[f"ppt/slides/slide{i}.xml"] = slide
        parts[f"ppt/slides/_rels/slide{i}.xml.rels"] = info["rels"].encode()
        for name, path in info.items():
            if name != "rels" and name not in media_seen:
                parts[f"ppt/media/{name}"] = Path(path).read_bytes()
                media_seen.add(name)
    with zipfile.ZipFile(OUTPUT, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in parts.items():
            archive.writestr(name, data)
    with zipfile.ZipFile(OUTPUT) as archive:
        for name in archive.namelist():
            if name.endswith((".xml", ".rels")) or name == "[Content_Types].xml":
                ET.fromstring(archive.read(name))
        assert (
            len([n for n in archive.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)])
            == 12
        )
    print(f"Created {OUTPUT} ({OUTPUT.stat().st_size} bytes), 12 slides; all XML parts parse")


if __name__ == "__main__":
    main()
