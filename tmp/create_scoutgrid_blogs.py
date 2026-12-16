from pathlib import Path
from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


OUT = Path("output/blogs")
OUT.mkdir(parents=True, exist_ok=True)

BLUE = "244B68"
GRAY = "666666"
LIGHT = "D9E2EA"
BLACK = "111111"


def set_cell_shading(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=100, start=120, bottom=100, end=120):
    tc = cell._tc
    tc_pr = tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for m, v in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{m}"))
        if node is None:
            node = OxmlElement(f"w:{m}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(v))
        node.set(qn("w:type"), "dxa")


def set_table_borders(table, color="D9D9D9", size="6"):
    tbl = table._tbl
    tbl_pr = tbl.tblPr
    borders = tbl_pr.first_child_found_in("w:tblBorders")
    if borders is None:
        borders = OxmlElement("w:tblBorders")
        tbl_pr.append(borders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        tag = f"w:{edge}"
        element = borders.find(qn(tag))
        if element is None:
            element = OxmlElement(tag)
            borders.append(element)
        element.set(qn("w:val"), "single")
        element.set(qn("w:sz"), size)
        element.set(qn("w:space"), "0")
        element.set(qn("w:color"), color)


def add_bottom_border(paragraph, color=LIGHT, size="8"):
    p = paragraph._p
    p_pr = p.get_or_add_pPr()
    p_bdr = p_pr.find(qn("w:pBdr"))
    if p_bdr is None:
        p_bdr = OxmlElement("w:pBdr")
        p_pr.append(p_bdr)
    bottom = p_bdr.find(qn("w:bottom"))
    if bottom is None:
        bottom = OxmlElement("w:bottom")
        p_bdr.append(bottom)
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), size)
    bottom.set(qn("w:space"), "6")
    bottom.set(qn("w:color"), color)


def add_left_border(paragraph, color=BLUE, size="16"):
    p = paragraph._p
    p_pr = p.get_or_add_pPr()
    p_bdr = p_pr.find(qn("w:pBdr"))
    if p_bdr is None:
        p_bdr = OxmlElement("w:pBdr")
        p_pr.append(p_bdr)
    left = p_bdr.find(qn("w:left"))
    if left is None:
        left = OxmlElement("w:left")
        p_bdr.append(left)
    left.set(qn("w:val"), "single")
    left.set(qn("w:sz"), size)
    left.set(qn("w:space"), "10")
    left.set(qn("w:color"), color)


def set_keep_with_next(paragraph):
    p_pr = paragraph._p.get_or_add_pPr()
    keep = OxmlElement("w:keepNext")
    p_pr.append(keep)


def set_no_split(paragraph):
    p_pr = paragraph._p.get_or_add_pPr()
    cant = OxmlElement("w:cantSplit")
    p_pr.append(cant)


def configure_styles(doc):
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11)
    section.top_margin = Inches(0.72)
    section.bottom_margin = Inches(0.68)
    section.left_margin = Inches(0.82)
    section.right_margin = Inches(0.82)

    normal = doc.styles["Normal"]
    normal.font.name = "Aptos"
    normal.font.size = Pt(10.8)
    normal.font.color.rgb = RGBColor.from_string(BLACK)
    normal.paragraph_format.space_after = Pt(8)
    normal.paragraph_format.line_spacing = 1.12

    for name, size, color, before, after in [
        ("Title", 27, BLACK, 3, 12),
        ("Heading 1", 17, BLACK, 18, 7),
        ("Heading 2", 12.5, BLUE, 12, 5),
    ]:
        style = doc.styles[name]
        style.font.name = "Aptos Display" if name != "Heading 2" else "Aptos"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor.from_string(color)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True

    if "Deck" not in [s.name for s in doc.styles]:
        deck = doc.styles.add_style("Deck", WD_STYLE_TYPE.PARAGRAPH)
    else:
        deck = doc.styles["Deck"]
    deck.font.name = "Aptos"
    deck.font.size = Pt(13)
    deck.font.italic = True
    deck.font.color.rgb = RGBColor.from_string(GRAY)
    deck.paragraph_format.space_after = Pt(8)
    deck.paragraph_format.line_spacing = 1.05

    if "Kicker" not in [s.name for s in doc.styles]:
        kicker = doc.styles.add_style("Kicker", WD_STYLE_TYPE.PARAGRAPH)
    else:
        kicker = doc.styles["Kicker"]
    kicker.font.name = "Aptos"
    kicker.font.size = Pt(8.5)
    kicker.font.bold = True
    kicker.font.color.rgb = RGBColor.from_string(BLUE)
    kicker.paragraph_format.space_after = Pt(7)

    if "Small Gray" not in [s.name for s in doc.styles]:
        small = doc.styles.add_style("Small Gray", WD_STYLE_TYPE.PARAGRAPH)
    else:
        small = doc.styles["Small Gray"]
    small.font.name = "Aptos"
    small.font.size = Pt(8.5)
    small.font.color.rgb = RGBColor.from_string(GRAY)
    small.paragraph_format.space_after = Pt(4)


def add_text(doc, text, style=None, bold_prefix=None):
    p = doc.add_paragraph(style=style)
    if bold_prefix and text.startswith(bold_prefix):
        r = p.add_run(bold_prefix)
        r.bold = True
        p.add_run(text[len(bold_prefix):])
    else:
        p.add_run(text)
    return p


def add_bullets(doc, items):
    for item in items:
        p = doc.add_paragraph(style="List Bullet")
        p.paragraph_format.left_indent = Inches(0.22)
        p.paragraph_format.first_line_indent = Inches(-0.12)
        p.paragraph_format.space_after = Pt(5)
        if isinstance(item, tuple):
            lead, rest = item
            run = p.add_run(lead)
            run.bold = True
            p.add_run(rest)
        else:
            p.add_run(item)


def add_blockquote(doc, text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.18)
    p.paragraph_format.right_indent = Inches(0.12)
    p.paragraph_format.space_before = Pt(7)
    p.paragraph_format.space_after = Pt(12)
    p.paragraph_format.line_spacing = 1.08
    add_left_border(p)
    r = p.add_run(text)
    r.italic = True
    r.font.size = Pt(12.2)
    r.font.color.rgb = RGBColor.from_string(BLUE)
    return p


def add_callout(doc, lead, text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after = Pt(11)
    p.paragraph_format.left_indent = Inches(0.04)
    run = p.add_run(lead + " ")
    run.bold = True
    run.font.color.rgb = RGBColor.from_string(BLUE)
    p.add_run(text)
    add_bottom_border(p, color=LIGHT, size="6")
    return p


def add_feature_table(doc, rows):
    p = doc.add_paragraph("ScoutGrid workflow", style="Heading 2")
    set_keep_with_next(p)
    table = doc.add_table(rows=1, cols=2)
    table.autofit = False
    table.columns[0].width = Inches(1.55)
    table.columns[1].width = Inches(5.25)
    set_table_borders(table)
    header = table.rows[0].cells
    header[0].text = "Stage"
    header[1].text = "What happens"
    for cell in header:
        set_cell_shading(cell, BLUE)
        set_cell_margins(cell, 110, 130, 110, 130)
        for para in cell.paragraphs:
            for run in para.runs:
                run.bold = True
                run.font.color.rgb = RGBColor(255, 255, 255)
                run.font.size = Pt(9.2)
    for idx, (stage, detail) in enumerate(rows):
        cells = table.add_row().cells
        cells[0].text = stage
        cells[1].text = detail
        for cell in cells:
            set_cell_margins(cell, 105, 130, 105, 130)
            if idx % 2 == 1:
                set_cell_shading(cell, "F4F7F9")
            for para in cell.paragraphs:
                para.paragraph_format.space_after = Pt(0)
                for run in para.runs:
                    run.font.size = Pt(9.2)
        cells[0].paragraphs[0].runs[0].bold = True
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def add_sources(doc, sources):
    p = doc.add_paragraph("Source notes", style="Heading 2")
    set_keep_with_next(p)
    intro = doc.add_paragraph(style="Small Gray")
    intro.paragraph_format.space_after = Pt(2)
    intro.add_run("Public references used in the article. Recheck dynamic advisories and support dates before publication.")
    refs = doc.add_paragraph(style="Small Gray")
    refs.paragraph_format.left_indent = Inches(0.04)
    refs.paragraph_format.space_after = Pt(0)
    refs.paragraph_format.line_spacing = 0.95
    refs.paragraph_format.keep_together = True
    refs.add_run(" | ".join(label + " — " + url for label, url in sources))


def add_footer(doc):
    for section in doc.sections:
        footer = section.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        footer.paragraph_format.space_before = Pt(6)
        run = footer.add_run("SCOUTGRID  |  DRAFT FOR PUBLICATION")
        run.font.name = "Aptos"
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor.from_string(GRAY)


def build_blog(data):
    doc = Document()
    configure_styles(doc)
    add_footer(doc)

    p = doc.add_paragraph("← All blogs", style="Small Gray")
    p.paragraph_format.space_after = Pt(10)
    run = p.runs[0]
    run.font.color.rgb = RGBColor.from_string(BLUE)

    add_text(doc, data["kicker"].upper(), style="Kicker")
    add_text(doc, data["title"], style="Title")
    add_text(doc, data["deck"], style="Deck")
    date_p = add_text(doc, "Draft for publication  |  November 21, 2026", style="Small Gray")
    add_bottom_border(date_p, color=LIGHT, size="8")

    for block in data["opening"]:
        if block[0] == "p":
            add_text(doc, block[1])
        elif block[0] == "quote":
            add_blockquote(doc, block[1])

    p = doc.add_paragraph(data["slow_heading"], style="Heading 1")
    set_keep_with_next(p)
    add_bullets(doc, data["slow_bullets"])

    p = doc.add_paragraph(data["close_heading"], style="Heading 1")
    set_keep_with_next(p)
    add_text(doc, data["close_intro"])
    add_bullets(doc, data["close_bullets"])

    if data.get("table"):
        add_feature_table(doc, data["table"])

    p = doc.add_paragraph("In practice", style="Heading 1")
    set_keep_with_next(p)
    add_text(doc, data["practice"])

    p = doc.add_paragraph("The bigger picture", style="Heading 1")
    set_keep_with_next(p)
    add_text(doc, data["bigger"])

    p = doc.add_paragraph("Key takeaways", style="Heading 1")
    set_keep_with_next(p)
    add_bullets(doc, data["takeaways"])

    add_callout(doc, data["closing_lead"], data["closing_text"])

    out = OUT / data["slug"]
    docx_path = out.with_suffix(".docx")
    doc.save(docx_path)
    return docx_path


BLOGS = [
    {
        "slug": "after-php2shell-24-hour-exposure-response-playbook",
        "kicker": "Scoutgrid Blog  Vulnerability Response",
        "title": "After PHP2Shell The 24 Hour Exposure Response Playbook",
        "deck": "Inventory first response that turns a PHP disclosure into owned remediation work",
        "opening": [
            ("p", "A critical PHP disclosure creates a deceptively simple question: are we affected? In practice, answering it means finding every PHP runtime, mapping versions to the vulnerable product, separating internet-facing systems from dormant assets, and locating the team that can actually change the deployment."),
            ("p", "That is why a PHP incident is an inventory test before it is a patching test. A team can have a fix available and still lose the day rebuilding its footprint from application repositories, cloud consoles, CMDB records, and old spreadsheets."),
            ("quote", "The fastest remediation plan begins with a trustworthy answer to where the software is running."),
        ],
        "slow_heading": "What the slow path costs",
        "slow_bullets": [
            ("Uncertain blast radius. ", "Teams search for PHP by hostname or repository name, while the same runtime is deployed through containers, server images, managed services, and build artifacts."),
            ("Version ambiguity. ", "A product match is not enough. Applicability depends on the observed version, the version range in the advisory, the runtime mode, and whether the component is actually serving requests."),
            ("Severity without sequence. ", "A critical label does not say which internet-facing assets to fix first, who owns them, or what evidence closes the finding."),
            ("Ownership delay. ", "The remediation queue stalls when asset ownership is inferred from memory instead of being resolved from the systems that already contain team information."),
        ],
        "close_heading": "How Scoutgrid closes the gap",
        "close_intro": "Scoutgrid treats the PHP response as a continuous correlation and workflow problem. The result is a response path that can be inspected, assigned, and measured.",
        "close_bullets": [
            ("Inventory before investigation. ", "SBOM, GitHub or GHCR, CMDB, and AWS discovery paths feed normalized software identities and instances into one inventory."),
            ("Applicability with evidence. ", "CPE normalization and version-aware applicability decisions connect inventory components to vulnerability targets before findings are projected."),
            ("Priority that reflects exposure. ", "The vulnerability intelligence layer combines severity with signals such as CISA KEV and EPSS, so the queue reflects active risk and not only a base score."),
            ("A campaign with an owner. ", "The campaign workflow groups affected findings, assigns notify groups and watchlists, records exceptions, and tracks progress through closure."),
            ("A fix path, not a research task. ", "Fix Intelligence can attach upgrade, patch, or configuration guidance to the finding, with fallback guidance when confidence is limited."),
        ],
        "table": [
            ("Discover", "Locate PHP across SBOM, repositories, CMDB, cloud assets, and deployed software instances."),
            ("Correlate", "Normalize product identity, evaluate version ranges, and project only applicable states into findings."),
            ("Prioritize", "Combine severity, exploit status, exposure context, asset criticality, and SLA proximity."),
            ("Assign", "Resolve a responsible team and create a campaign with exceptions, notifications, and a watchlist."),
            ("Verify", "Require evidence that the affected component is upgraded, patched, removed, or otherwise mitigated."),
        ],
        "practice": "A PHP advisory lands on Monday morning. The old workflow starts with a spreadsheet request to every application team. The Scoutgrid workflow starts with the existing inventory, identifies applicable PHP instances, surfaces the highest-risk assets, resolves the responsible teams, and creates one tracked campaign. Analysts spend their time validating the response instead of reconstructing the environment.",
        "bigger": "PHP is only the example. The same operating model applies to any fast-moving vulnerability: inventory must be continuously reusable, intelligence must be continuously correlated, and remediation must have a clear owner. A disclosure becomes manageable when the organization can move from affected software to accountable work without creating a new investigation process each time.",
        "takeaways": [
            "PHP response speed is determined by inventory quality before it is determined by patch speed.",
            "A vulnerability finding is useful only when applicability, exposure, ownership, and next action are connected.",
            "Campaigns turn a critical CVE into coordinated work with exceptions and closure evidence.",
            "The goal is not to know that PHP is present. The goal is to know which PHP instances matter now and who can reduce the risk.",
        ],
        "closing_lead": "Other tools tell you that PHP may be vulnerable.",
        "closing_text": "Scoutgrid helps you prove where the exposure is, assign the work, and move it toward closure.",
        "sources": [
            ("PHP supported versions", "https://www.php.net/supported-versions.php"),
            ("PHP project security advisories", "https://www.php.net/"),
            ("Scoutgrid architecture and vulnerability flow", "prototype-app/docs/architecture.md"),
        ],
    },
    {
        "slug": "sbom-ai-bom-cbom-vendor-bom-what-each-inventory-answers",
        "kicker": "Scoutgrid Blog  Software Supply Chain",
        "title": "SBOM AI BOM CBOM and Vendor BOM What Each Inventory Answers",
        "deck": "Four views of software composition that become useful when they share one exposure workflow",
        "opening": [
            ("p", "An SBOM answers an important question: what software components are present? It does not answer every question a security team has to ask. Modern systems also depend on models, datasets, cryptographic primitives, external vendors, tools, and managed services."),
            ("p", "That is why organizations are accumulating several inventories. The problem is not the number of BOM types. The problem is treating each one as a separate report, with separate owners, separate exceptions, and no common way to connect a component to current exposure."),
            ("quote", "A BOM becomes operational when it can explain what is present, why it matters, and who can change it."),
        ],
        "slow_heading": "What fragmented BOMs cost",
        "slow_bullets": [
            ("Different inventories answer different questions. ", "An SBOM describes software dependencies, an AI-BOM describes AI building blocks, a CBOM describes cryptographic material, and a Vendor-BOM describes externally supplied components and services."),
            ("The same system appears in several places. ", "A single product can include an open-source library, an embedded model, a signing algorithm, and a vendor API. Separate reports make the relationship easy to miss."),
            ("Freshness becomes unclear. ", "A BOM is tied to a build, release, or scan scope. Without update history and correlation, a current vulnerability can be compared with an old snapshot."),
            ("Ownership gets divided. ", "Application, platform, data science, cryptography, and vendor-management teams may each own part of the answer, while no one owns the exposure chain."),
        ],
        "close_heading": "How Scoutgrid connects the views",
        "close_intro": "Scoutgrid’s BOM Grid is designed around one exposure picture rather than four disconnected dashboards. The code supports ingestion through the BOM management path, then normalizes identities so the inventories can participate in the same security workflow.",
        "close_bullets": [
            ("SBOM. ", "Tracks direct and transitive software components and connects them to vulnerability intelligence through normalized CPE and software identities."),
            ("AI-BOM. ", "Tracks models, agents, guardrails, knowledge bases, and MCP servers that make an AI system more than a single model endpoint."),
            ("CBOM. ", "Tracks cryptographic assets and supports the inventory needed for algorithm changes, certificate replacement, and post-quantum migration."),
            ("Vendor-BOM. ", "Makes externally supplied components and services visible alongside internally built software, so third-party exposure does not disappear at the procurement boundary."),
            ("One workflow. ", "All four views can feed findings, ownership, suppression controls, remediation campaigns, and audit evidence instead of producing another static report."),
        ],
        "table": [
            ("SBOM", "What software dependencies are in this product, including transitive components?"),
            ("AI-BOM", "Which models, agents, tools, guardrails, data stores, and AI services make up this system?"),
            ("CBOM", "Where are cryptographic algorithms, keys, certificates, protocols, and libraries used?"),
            ("Vendor-BOM", "Which externally supplied components and services are part of the delivered capability?"),
        ],
        "practice": "A product team receives a new vulnerability notice. The SBOM shows a vulnerable library, the AI-BOM shows a model-serving agent that calls the affected service, the CBOM shows the signing library used by the deployment pipeline, and the Vendor-BOM shows the managed service boundary. Instead of opening four tickets, the team can evaluate the connected exposure, assign the right owners, and track one remediation effort with explicit evidence.",
        "bigger": "The value of BOMs is not the acronym. It is the ability to keep a defensible record of what a system contains as the system changes. CISA’s minimum-elements guidance emphasizes version-level updates and complete component coverage, including transitive dependencies. Scoutgrid’s opportunity is to connect that transparency to vulnerability intelligence and operational action rather than leaving it as a compliance artifact.",
        "takeaways": [
            "SBOM, AI-BOM, CBOM, and Vendor-BOM are complementary views, not competing reports.",
            "A shared identity and exposure model makes relationships between software, AI, cryptography, and vendors visible.",
            "BOM freshness and ownership matter as much as BOM generation.",
            "The useful question is not which BOM a team has. It is whether the organization can act on what the BOM reveals.",
        ],
        "closing_lead": "A BOM tells you what is inside the system.",
        "closing_text": "Scoutgrid helps you connect that inventory to current exposure, accountable owners, and a path to remediation.",
        "sources": [
            ("CISA Minimum Elements for an SBOM", "https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf"),
            ("Scoutgrid BOM and CBOM architecture", "prototype-app/docs/architecture.md"),
            ("NIST AI RMF Generative AI Profile", "https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence"),
        ],
    },
    {
        "slug": "pqc-migration-starts-with-a-cryptographic-inventory",
        "kicker": "Scoutgrid Blog  Cryptographic Resilience",
        "title": "PQC Migration Starts With a Cryptographic Inventory",
        "deck": "The first post-quantum migration milestone is knowing where vulnerable cryptography is used",
        "opening": [
            ("p", "Post-quantum cryptography is often introduced as a future algorithm upgrade. For most organizations, the difficult work arrives earlier: finding every place where cryptography is embedded in applications, services, certificates, protocols, build pipelines, devices, and vendor products."),
            ("p", "A migration plan built from assumptions will miss the systems that are hardest to replace. A migration plan built from inventory can identify high-value data, long-lived secrets, vulnerable algorithms, ownership, dependencies, and the order in which changes can be tested."),
            ("quote", "You cannot become crypto agile until you can see where cryptography lives."),
        ],
        "slow_heading": "What the invisible crypto problem costs",
        "slow_bullets": [
            ("Cryptography is distributed. ", "Algorithms and protocols appear in application code, libraries, infrastructure, certificates, identity systems, databases, backups, and third-party services."),
            ("The business context is missing. ", "A cryptographic asset can protect a public website, a long-lived archive, a device fleet, or a high-value signing workflow. Those uses do not have the same migration urgency."),
            ("Ownership is unclear. ", "Security teams may identify an algorithm, but the application, platform, PKI, data, or vendor team controls the change."),
            ("Replacement is not a one-line upgrade. ", "Changing an algorithm can affect interoperability, certificate chains, protocol negotiation, performance, key management, and stored data."),
        ],
        "close_heading": "How Scoutgrid supports a migration starting point",
        "close_intro": "Scoutgrid’s CBOM capability provides the inventory layer for a practical PQC program. The objective is not to claim that one dashboard completes a migration. The objective is to make the migration scope visible and actionable.",
        "close_bullets": [
            ("Discover cryptographic assets. ", "Collect CBOM data through the BOM management path and identify algorithms, libraries, certificates, protocols, and related system context."),
            ("Connect assets to software and services. ", "Relate cryptographic records to the application, cloud asset, vendor dependency, or AI system that depends on them."),
            ("Prioritize by exposure and lifetime. ", "Rank systems that protect long-lived sensitive data, use quantum-vulnerable public-key algorithms, or sit on critical trust boundaries."),
            ("Assign migration work. ", "Use ownership and campaign workflows to give each migration item an accountable team, decision, due date, exception, or replacement plan."),
            ("Track evidence. ", "Record the chosen replacement, test result, deployment evidence, and remaining compatibility work so crypto agility becomes an operating process."),
        ],
        "table": [
            ("Inventory", "Identify algorithms, certificates, protocols, libraries, keys, and cryptographic dependencies."),
            ("Classify", "Record the data, trust boundary, business criticality, lifetime, and replacement constraints."),
            ("Prioritize", "Bring forward high-value, long-lived, externally exposed, or difficult-to-replace uses."),
            ("Migrate", "Plan replacement, interoperability testing, rollout, rollback, and vendor coordination."),
            ("Verify", "Keep evidence of the new configuration and confirm the vulnerable path is removed or controlled."),
        ],
        "practice": "A security team begins with a cryptographic inventory rather than a deadline spreadsheet. The CBOM identifies a legacy signing algorithm in a release pipeline, a certificate chain used by an internet-facing service, and a vendor integration with unclear algorithm support. Each record is assigned to the team that can change it, grouped into a migration campaign, and tracked through test evidence. The result is a sequence of engineering decisions instead of a list of unknowns.",
        "bigger": "NIST’s post-quantum guidance points organizations toward migration from quantum-vulnerable algorithms and emphasizes identifying where those algorithms are used. Scoutgrid can make that guidance operational by connecting cryptographic inventory to the same ownership, exposure, campaign, and evidence model used for software vulnerabilities. PQC readiness is therefore not a one-time report. It is an inventory and change-management discipline.",
        "takeaways": [
            "PQC migration starts with visibility into cryptographic usage, not with selecting a library in isolation.",
            "A CBOM should connect cryptographic assets to systems, data, owners, vendors, and migration constraints.",
            "The highest-priority work is shaped by data lifetime, trust boundaries, exposure, and replacement difficulty.",
            "Crypto agility becomes real when migration decisions are assigned, tested, evidenced, and revisited as systems change.",
        ],
        "closing_lead": "PQC is not only an algorithm decision.",
        "closing_text": "It is an inventory, ownership, testing, and migration program that Scoutgrid can help teams make visible and manageable.",
        "sources": [
            ("NIST Post-Quantum Cryptography project", "https://csrc.nist.gov/projects/post-quantum-cryptography"),
            ("NIST PQC migration FAQ", "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/"),
            ("NIST Transition to Post-Quantum Cryptography Standards", "https://www.nist.gov/publications/transition-post-quantum-cryptography-standards"),
            ("Scoutgrid BOM and CBOM architecture", "prototype-app/docs/architecture.md"),
        ],
    },
]


if __name__ == "__main__":
    for blog in BLOGS:
        print(build_blog(blog))
