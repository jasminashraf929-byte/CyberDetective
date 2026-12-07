"""Visual components for the Streamlit UI: theme CSS, HTML widgets and Altair chart builders.

Pure functions: they take findings / correlation results and return HTML strings or Altair charts, so the app
stays declarative and these pieces can be reused in notebooks.

Palettes were checked with a colour-vision-deficiency validator against the page surface #FFF5F6:
* severity is an ordered single-hue (burgundy) ramp — light → dark = low → critical;
* agents are a categorical palette in fixed order (identity, never rank).
"""
from __future__ import annotations

import base64
import html
import json
from collections import Counter, defaultdict

import altair as alt
import pandas as pd

from .icons import css as icon_css
from .icons import icon
from .models import SEVERITY_RANK, STAGES, dt12, t12, ts_of

BURGUNDY, ROSE, PINK, BLUSH, INK, MUTED = "#800020", "#B84A6C", "#F7CAC9", "#FFF5F6", "#3B0A1B", "#8A6670"
GRID, NEUTRAL = "#F1D9DE", "#CBB7BD"
FONT = "'Segoe UI', Inter, -apple-system, BlinkMacSystemFont, Roboto, sans-serif"
SEV_ORDER = ["low", "medium", "high", "critical"]
SEVERITY_COLORS = {"low": "#D68A9E", "medium": "#B84A6C", "high": "#86193A", "critical": "#4A0616"}
SEV_TEXT = {"low": INK, "medium": "#FFFFFF", "high": "#FFFFFF", "critical": "#FFFFFF"}
AGENT_ORDER = ["ProcessAgent", "FileActivityAgent", "NetworkAgent", "SystemEventsAgent", "ThreatIntelAgent"]
AGENT_COLORS = dict(zip(AGENT_ORDER, ["#A3264B", "#2F6FA8", "#C17A12", "#0F9483", "#7550A8"]))
VERDICT_STYLE = {"Supported": ("#4A0616", "check-circle"), "Plausible": ("#B84A6C", "alert-circle"),
                 "Weak": ("#8A6670", "minus-circle"), "Contradicted": ("#5A5A5A", "x-circle")}
TACTIC_ICON = {  # icon names from icons.py
    "Reconnaissance": "eye", "Initial Access": "log-in", "Execution": "terminal", "Persistence": "anchor",
    "Privilege Escalation": "arrow-up", "Defense Evasion": "eye-off", "Credential Access": "key",
    "Discovery": "compass", "Lateral Movement": "repeat", "Collection": "folder", "Command and Control": "radio",
    "Exfiltration": "upload", "Impact": "zap",
}
KIND_ICON = {"proc": "process", "file": "file", "ip": "globe", "net": "link"}
e = html.escape


# ------------------------------------------------------------------ decorative art
def network_motif(w: int = 560, h: int = 440, seed: int = 7, color: str = BURGUNDY, opacity: float = 0.10,
                  n: int = 26) -> str:
    """A deterministic 'provenance graph' drawing (nodes + edges) as a data-URI SVG. Used only in the hero's own
    art column, never behind text."""
    x = seed
    def rnd():  # tiny LCG so the pattern is identical on every run
        nonlocal x
        x = (1103515245 * x + 12345) % (2 ** 31)
        return x / 2 ** 31
    pts = [(30 + rnd() * (w - 60), 30 + rnd() * (h - 60)) for _ in range(n)]
    edges = set()
    for i, (ax, ay) in enumerate(pts):  # connect each node to its two nearest neighbours
        near = sorted(range(n), key=lambda j: (pts[j][0] - ax) ** 2 + (pts[j][1] - ay) ** 2)[1:3]
        edges |= {tuple(sorted((i, j))) for j in near}
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
             f'fill="none" stroke="{color}" stroke-opacity="{opacity}" stroke-width="1.6">']
    parts += [f'<line x1="{pts[i][0]:.0f}" y1="{pts[i][1]:.0f}" x2="{pts[j][0]:.0f}" y2="{pts[j][1]:.0f}"/>'
              for i, j in sorted(edges)]
    for k, (px, py) in enumerate(pts):
        if k % 5 == 0:   # files as squares, processes as circles, a few hubs filled
            parts.append(f'<rect x="{px - 6:.0f}" y="{py - 6:.0f}" width="12" height="12" rx="3"/>')
        elif k % 4 == 0:
            parts.append(f'<circle cx="{px:.0f}" cy="{py:.0f}" r="7" fill="{color}" fill-opacity="{opacity * .8:.2f}"/>')
        else:
            parts.append(f'<circle cx="{px:.0f}" cy="{py:.0f}" r="5"/>')
    parts.append("</svg>")
    return "data:image/svg+xml;base64," + base64.b64encode("".join(parts).encode()).decode()


_HERO_ART = network_motif(w=300, h=170, seed=3, n=15, color="#FFFFFF", opacity=0.75)

# ------------------------------------------------------------------ theme
CSS = f"""<style>
/* page: a soft aurora of rose light (colour only: no lines or shapes ever sit behind text) */
.stApp {{
  background-color: #FFF7F8 !important;
  background-image:
    radial-gradient(52rem 34rem at 108% -10%, rgba(247,202,201,.95), rgba(247,202,201,0) 62%),
    radial-gradient(40rem 30rem at 30% -18%, rgba(255,224,230,.9), rgba(255,224,230,0) 60%),
    radial-gradient(46rem 32rem at -12% 110%, rgba(184,74,108,.16), rgba(184,74,108,0) 60%),
    radial-gradient(36rem 26rem at 100% 105%, rgba(128,0,32,.08), rgba(128,0,32,0) 60%),
    linear-gradient(165deg, #FFFBFC 0%, #FFF4F6 50%, #FCEBEF 100%) !important;
  background-attachment: fixed !important;
}}
[data-testid="stHeader"] {{ background: linear-gradient(90deg, {BURGUNDY}, {ROSE} 55%, {PINK}) top / 100% 3px no-repeat,
  rgba(255,248,249,.72) !important; backdrop-filter: blur(12px); }}
[data-testid="stMain"], [data-testid="stAppViewContainer"], [data-testid="stBottomBlockContainer"] {{ background: transparent !important; }}
.block-container {{ padding-top: 3.4rem; }}
h1, h2, h3, h4 {{ color: {BURGUNDY}; font-weight: 700; letter-spacing: -0.01em; }}
code {{ color: {BURGUNDY}; }}

/* content surfaces: charts, tables, expanders and alerts sit on white cards */
[data-testid="stVegaLiteChart"], [data-testid="stArrowVegaLiteChart"] {{ background: #fff; border: 1px solid {GRID};
  border-radius: 14px; padding: 0; overflow: hidden; box-shadow: 0 1px 3px rgba(128,0,32,.06); }}
[data-testid="stExpander"] details {{ background: #fff; border-radius: 12px; border-color: {GRID}; }}
[data-testid="stDataFrame"] {{ background: #fff; border-radius: 10px; }}
div[data-testid="stAlert"] {{ border-radius: 12px; }}
.stTabs [role="tablist"] {{ gap: 4px; flex-wrap: wrap; overflow: visible !important; background: rgba(255,255,255,.7);
  backdrop-filter: blur(8px); border: 1px solid {GRID}; border-radius: 14px; padding: 5px; }}
.stTabs [role="tab"] {{ border-radius: 10px; padding: 6px 11px; height: auto; margin: 0 !important; flex: none; }}
.stTabs [aria-selected="true"] {{ background: {BURGUNDY}; color: #fff !important; font-weight: 600;
  box-shadow: 0 2px 8px rgba(128,0,32,.25); }}
.stTabs [aria-selected="true"] p, .stTabs [aria-selected="true"] span {{ color: #fff !important; }}
.stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"],
.stTabs button[aria-label^="Scroll tabs"] {{ display: none !important; }}
div[data-testid="stMetric"] {{ background: #fff; border: 1px solid {GRID}; border-left: 4px solid {BURGUNDY};
  border-radius: 12px; padding: 10px 14px; box-shadow: 0 1px 2px rgba(128,0,32,.06); }}
[data-testid="stMetricValue"] {{ color: {BURGUNDY}; }}
.cd-hero, .cd-card, .cd-kpis, .cd-steps, .cd-chain, .cd-story, .cd-matrix, .cd-legend, .cd-checks, .cd-brand,
.cd-side, .cd-sidefoot {{ font-family: {FONT}; }}

/* sidebar: clean white panel, grouped cards, rounded controls */
[data-testid="stSidebar"] {{ background: linear-gradient(180deg, #FFFFFF 0%, #FFF8F9 100%) !important;
  border-right: 1px solid {GRID}; box-shadow: 6px 0 28px rgba(128,0,32,.05); }}
[data-testid="stSidebar"] > div {{ background: transparent !important; }}
[data-testid="stSidebarHeader"] {{ height: 2.6rem; min-height: 2.6rem; }}
[data-testid="stSidebarUserContent"] {{ padding-top: 0; }}
[data-testid="stSidebar"] [data-testid="stLayoutWrapper"] > [data-testid="stVerticalBlock"] {{ background: #fff;
  border-color: {GRID} !important; border-radius: 16px !important; padding: 14px 13px !important;
  box-shadow: 0 1px 3px rgba(128,0,32,.05); }}
[data-testid="stSidebar"] [data-baseweb="input"], [data-testid="stSidebar"] [data-baseweb="select"] > div,
[data-testid="stSidebar"] [data-baseweb="base-input"] {{ border-radius: 10px !important; }}
[data-testid="stSidebar"] [data-testid="stFileUploaderDropzone"] {{ background: {BLUSH}; border: 1.5px dashed #E3AEBB;
  border-radius: 12px; }}
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p {{ font-size: .82rem; font-weight: 600; color: {INK}; }}
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] {{ font-size: .76rem; line-height: 1.4; }}
[data-testid="stSidebar"] [data-testid="stExpander"] details {{ border-radius: 16px; }}
.cd-brand {{ display: flex; align-items: center; gap: 12px; padding: 2px 2px 14px; margin-bottom: 4px;
  border-bottom: 1px solid {GRID}; }}
.cd-brand .lg {{ width: 42px; height: 42px; flex: none; border-radius: 12px; display: flex; align-items: center;
  justify-content: center; font-size: 1.35rem; color: #fff; background: linear-gradient(135deg, {BURGUNDY}, {ROSE});
  box-shadow: 0 4px 12px rgba(128,0,32,.25); }}
.cd-brand b {{ display: block; font-size: 1.08rem; color: {INK}; line-height: 1.2; }}
.cd-brand small {{ display: block; color: {MUTED}; font-size: .74rem; }}
.cd-side {{ display: flex; align-items: center; gap: 9px; margin: 2px 0 0; }}
.cd-side .num {{ width: 26px; height: 26px; flex: none; border-radius: 8px; display: flex; align-items: center;
  justify-content: center; background: {BLUSH}; color: {BURGUNDY}; border: 1px solid {GRID}; font-size: .95rem; }}
.cd-side b {{ font-size: .9rem; color: {INK}; display: block; line-height: 1.2; }}
.cd-side small {{ font-size: .72rem; color: {MUTED}; display: block; line-height: 1.25; }}
.cd-sidefoot {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }}
.cd-pill {{ display: inline-flex; align-items: center; gap: 5px; border-radius: 999px; padding: 3px 10px; font-size: .72rem;
  font-weight: 600; background: {BLUSH}; border: 1px solid {GRID}; color: #6B2C3E; }}
.cd-pill.on {{ background: {BURGUNDY}; border-color: {BURGUNDY}; color: #fff; }}

/* hero: text column + its own art column (the drawing never sits behind the words) */
.cd-hero {{ display: grid; grid-template-columns: minmax(0, 1fr) 300px; gap: 28px; align-items: center;
  background: linear-gradient(120deg, {BURGUNDY} 0%, #9E1F45 50%, {ROSE} 100%); color: #fff;
  border-radius: 20px; padding: 24px 28px; margin-bottom: 14px; box-shadow: 0 10px 28px rgba(128,0,32,.20); }}
.cd-hero .eyebrow {{ font-size: .72rem; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; opacity: .8; }}
.cd-hero h1 {{ color: #fff; margin: 4px 0 0; padding: 0; font-size: 2.1rem; font-weight: 800; display: flex;
  align-items: center; gap: 12px; }}
.cd-hero p {{ margin: 6px 0 12px; opacity: .92; max-width: 820px; }}
.cd-hero .art {{ height: 170px; border-radius: 16px; background: rgba(255,255,255,.08) url("{_HERO_ART}") center / contain no-repeat;
  border: 1px solid rgba(255,255,255,.18); }}
@media (max-width: 1150px) {{ .cd-hero {{ grid-template-columns: 1fr; }} .cd-hero .art {{ display: none; }} }}
.cd-chip {{ display: inline-block; background: rgba(255,255,255,.16); border: 1px solid rgba(255,255,255,.35);
  color: #fff; border-radius: 999px; padding: 3px 11px; margin: 0 6px 4px 0; font-size: .78rem; }}

.cd-steps {{ display: grid; gap: 0; margin: 4px 0 16px; padding: 12px 6px 10px; background: rgba(255,255,255,.75);
  border: 1px solid {GRID}; border-radius: 16px; }}
.cd-step {{ position: relative; display: flex; flex-direction: column; align-items: center; gap: 6px; text-align: center;
  color: {MUTED}; font-size: .74rem; font-weight: 600; line-height: 1.2; padding: 0 4px; }}
.cd-step:not(:first-child)::before {{ content: ""; position: absolute; top: 12px; right: 50%; width: 100%; height: 2px;
  background: {GRID}; }}
.cd-step .n {{ position: relative; z-index: 1; width: 26px; height: 26px; border-radius: 50%; display: flex;
  align-items: center; justify-content: center; border: 2px solid {NEUTRAL}; background: #fff; font-size: .74rem;
  font-weight: 700; }}
.cd-step.done {{ color: {BURGUNDY}; }}
.cd-step.done::before {{ background: {BURGUNDY}; }}
.cd-step.done .n {{ background: {BURGUNDY}; border-color: {BURGUNDY}; color: #fff; }}

.cd-kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(116px, 1fr)); gap: 10px; margin: 8px 0 16px; }}
.cd-kpi {{ background: #fff; border: 1px solid {GRID}; border-radius: 14px; padding: 12px 14px;
  box-shadow: 0 1px 2px rgba(128,0,32,.05); }}
.cd-kpi .lab {{ color: {MUTED}; font-size: .74rem; text-transform: uppercase; letter-spacing: .05em; font-weight: 600; }}
.cd-kpi .val {{ white-space: nowrap; color: {INK}; font-size: 1.4rem; font-weight: 700; line-height: 1.25; margin-top: 2px; }}
.cd-kpi .sub {{ color: {MUTED}; font-size: .76rem; }}
.cd-kpi .ic {{ float: right; font-size: 1.15rem; color: {BURGUNDY}; opacity: .75; }}

.cd-card {{ background: #fff; border: 1px solid {GRID}; border-radius: 16px; padding: 16px 20px; margin-bottom: 14px;
  box-shadow: 0 1px 3px rgba(128,0,32,.06); }}
.cd-card h4 {{ margin: 0 0 8px; font-size: 1rem; }}
.cd-sec {{ color: {MUTED}; font-size: .78rem; text-transform: uppercase; letter-spacing: .07em; font-weight: 700;
  margin: 18px 0 8px; }}

.cd-verdict {{ display: grid; grid-template-columns: 170px 1fr; gap: 22px; align-items: center; }}
.cd-verdict .big {{ font-size: 3rem; font-weight: 800; color: {BURGUNDY}; line-height: 1; }}
.cd-verdict .meter {{ height: 6px; background: {GRID}; border-radius: 3px; margin: 8px 0 4px; overflow: hidden; }}
.cd-verdict .meter > div {{ height: 100%; background: {BURGUNDY}; border-radius: 3px; }}
.cd-badge {{ display: inline-flex; align-items: center; gap: 5px; border-radius: 999px; padding: 2px 10px;
  font-size: .74rem; font-weight: 600; }}
.cd-card h4 .cdi, .cd-sec .cdi {{ margin-right: 6px; color: {BURGUNDY}; }}
.cd-tag .cdi {{ margin-right: 4px; opacity: .8; }}
.cd-ev .hd .cdi {{ color: {BURGUNDY}; margin-right: 3px; }}
.cd-col .h .cdi {{ display: block; margin: 0 auto 3px; font-size: 1.05rem; }}
.cd-verdict .title {{ font-size: 1.15rem; font-weight: 700; color: {INK}; margin: 4px 0 6px; }}
.cd-verdict .narr {{ color: #5A3440; font-size: .9rem; line-height: 1.45; }}

.cd-chainwrap {{ container-type: inline-size; }}
.cd-chain {{ display: grid; grid-template-columns: repeat(7, minmax(0, 1fr)); gap: 8px; padding: 4px 0 8px; }}
@container (min-width: 1500px) {{ .cd-chain {{ grid-template-columns: repeat(13, minmax(0, 1fr)); }} }}
@container (max-width: 860px) {{ .cd-chain {{ grid-template-columns: repeat(5, minmax(0, 1fr)); }} }}
@container (max-width: 520px) {{ .cd-chain {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }} }}
.cd-stage {{ min-width: 0; border-radius: 12px; padding: 10px 6px; border: 1px dashed {NEUTRAL};
  background: rgba(255,255,255,.55); color: {NEUTRAL}; text-align: center; font-size: .74rem; line-height: 1.25;
  overflow-wrap: break-word; hyphens: auto; }}
.cd-stage .ic {{ font-size: 1.3rem; display: block; margin: 0 auto 3px; opacity: .6; }}
.cd-stage .nm {{ font-weight: 600; display: block; margin-top: 2px; }}
.cd-stage.on {{ border: 1px solid {BURGUNDY}; background: #fff; color: {INK}; box-shadow: 0 2px 6px rgba(128,0,32,.12); }}
.cd-stage.on .ic {{ color: {BURGUNDY}; opacity: 1; }}
.cd-stage .ct {{ display: inline-block; margin-top: 5px; background: {BURGUNDY}; color: #fff; border-radius: 999px;
  padding: 1px 8px; font-weight: 700; }}
.cd-stage .tm {{ display: block; color: {MUTED}; margin-top: 3px; font-variant-numeric: tabular-nums; }}

.cd-story {{ position: relative; margin-left: 8px; padding-left: 26px; border-left: 2px solid {GRID}; }}
.cd-ev {{ position: relative; margin-bottom: 12px; }}
.cd-ev .dot {{ position: absolute; left: -35px; top: 14px; width: 14px; height: 14px; border-radius: 50%;
  border: 3px solid {BLUSH}; }}
.cd-ev .box {{ background: #fff; border: 1px solid {GRID}; border-radius: 12px; padding: 10px 14px; }}
.cd-ev .hd {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; font-size: .78rem; color: {MUTED}; }}
.cd-ev .tm {{ font-variant-numeric: tabular-nums; font-weight: 700; color: {INK}; }}
.cd-ev .tt {{ font-weight: 600; color: {INK}; margin: 4px 0 4px; font-size: .92rem; }}
.cd-tag {{ display: inline-block; background: {BLUSH}; border: 1px solid {GRID}; color: #6B2C3E; border-radius: 6px;
  padding: 1px 7px; font-size: .74rem; margin: 2px 4px 0 0; font-family: ui-monospace, Menlo, Consolas, monospace; }}

.cd-matrix {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(124px, 1fr)); gap: 14px 8px;
  align-items: start; padding-bottom: 6px; }}
.cd-col .h {{ background: {INK}; color: #fff; border-radius: 10px 10px 4px 4px; padding: 8px 8px; font-size: .74rem;
  font-weight: 700; text-align: center; min-height: 48px; }}
.cd-col.off .h {{ background: #E8D9DD; color: {MUTED}; }}
.cd-col .h small {{ display: block; font-weight: 500; opacity: .8; }}
.cd-tile {{ border-radius: 8px; padding: 7px 8px; margin-top: 6px; font-size: .74rem; line-height: 1.25; }}
.cd-tile b {{ display: block; font-size: .78rem; }}
.cd-tile.sep {{ background: #fff !important; color: {INK} !important; border: 1px dashed {NEUTRAL}; }}
.cd-empty {{ margin-top: 6px; border: 1px dashed {GRID}; border-radius: 8px; height: 34px; }}

.cd-tlist {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(330px, 1fr)); gap: 8px 14px;
  margin: 2px 0 18px; font-family: {FONT}; }}
.cd-tlist .it {{ display: flex; gap: 10px; align-items: flex-start; background: #fff; border: 1px solid {GRID};
  border-radius: 12px; padding: 8px 12px; }}
.cd-tlist .no {{ flex: none; width: 26px; height: 26px; border-radius: 50%; border: 2px solid; display: flex;
  align-items: center; justify-content: center; font-size: .78rem; font-weight: 700; }}
.cd-tlist .hd {{ font-size: .74rem; color: {MUTED}; }}
.cd-tlist .hd b {{ color: {INK}; font-variant-numeric: tabular-nums; }}
.cd-tlist .hd .cdi {{ margin: 0 3px 0 1px; }}
.cd-tlist .tt {{ font-size: .86rem; color: {INK}; font-weight: 600; line-height: 1.3; margin-top: 1px; }}
.cd-legend {{ display: flex; gap: 14px; flex-wrap: wrap; font-size: .8rem; color: {INK}; margin: 4px 0 8px; }}
.cd-legend span i {{ display: inline-block; width: 12px; height: 12px; margin-right: 6px; vertical-align: -1px; }}

.cd-checks {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px 18px; margin: 10px 0; }}
.cd-check .l {{ display: flex; justify-content: space-between; font-size: .78rem; color: {MUTED}; }}
.cd-check .l b {{ color: {INK}; }}
.cd-check .m {{ height: 6px; background: {GRID}; border-radius: 3px; margin-top: 4px; overflow: hidden; }}
.cd-check .m > div {{ height: 100%; border-radius: 3px; }}
""" + icon_css() + "\n</style>"


def hero(title: str, subtitle: str, chips: list[str], icon_name: str = "logo", eyebrow: str = "") -> str:
    eb = f'<div class="eyebrow">{e(eyebrow)}</div>' if eyebrow else ""
    return (f'<div class="cd-hero"><div>{eb}<h1>{icon(icon_name)}{e(title)}</h1><p>{e(subtitle)}</p>'
            + "".join(f'<span class="cd-chip">{e(c)}</span>' for c in chips)
            + '</div><div class="art" role="img" aria-label="provenance graph illustration"></div></div>')


def brand(title: str, subtitle: str) -> str:
    return (f'<div class="cd-brand"><span class="lg">{icon("logo")}</span>'
            f'<div><b>{e(title)}</b><small>{e(subtitle)}</small></div></div>')


def side_head(icon_name: str, title: str, sub: str = "") -> str:
    return (f'<div class="cd-side"><span class="num">{icon(icon_name)}</span><div><b>{e(title)}</b>'
            + (f"<small>{e(sub)}</small>" if sub else "") + "</div></div>")


def pills(items: list[tuple[str, str, bool]]) -> str:
    """items: (icon name, text, highlighted)"""
    return '<div class="cd-sidefoot">' + "".join(
        f'<span class="cd-pill{" on" if on else ""}">{icon(ic)}{e(t)}</span>' for ic, t, on in items) + "</div>"


def stepper(steps: list[str], done: int) -> str:
    cells = "".join(f'<div class="cd-step{" done" if i < done else ""}"><span class="n">'
                    f'{icon("check") if i < done else i + 1}</span>{e(s)}</div>' for i, s in enumerate(steps))
    return f'<div class="cd-steps" style="grid-template-columns:repeat({len(steps)},minmax(0,1fr))">{cells}</div>'


def kpis(items: list[tuple]) -> str:
    """items: (icon name, label, value, sub)"""
    return '<div class="cd-kpis">' + "".join(
        f'<div class="cd-kpi">{icon(ic, "ic")}<div class="lab">{e(lab)}</div>'
        f'<div class="val">{e(str(val))}</div><div class="sub">{e(str(sub))}</div></div>'
        for ic, lab, val, sub in items) + "</div>"


def section(label: str, icon_name: str = "") -> str:
    return f'<div class="cd-sec">{icon(icon_name)}{e(label)}</div>'


def tag(icon_name: str, text: str) -> str:
    return f'<span class="cd-tag">{icon(icon_name)}{e(text)}</span>'


def sev_badge(sev: str) -> str:
    return (f'<span class="cd-badge" style="background:{SEVERITY_COLORS[sev]};color:{SEV_TEXT[sev]}">'
            f'{e(sev)}</span>')


def verdict_card(h: dict | None, span: str) -> str:
    if not h:
        return '<div class="cd-card">No hypothesis was generated.</div>'
    col, sym = VERDICT_STYLE.get(h["verdict"], (MUTED, "alert-circle"))
    conf = float(h["final_confidence"])
    narr = h.get("narrative", "")
    narr = narr if len(narr) < 420 else narr[:420].rsplit(" ", 1)[0] + " …"
    return (f'<div class="cd-card cd-verdict"><div><div class="big">{conf:.0%}</div>'
            f'<div class="meter"><div style="width:{conf * 100:.0f}%"></div></div>'
            f'<span class="cd-badge" style="background:{col};color:#fff">{icon(sym)}{e(h["verdict"])}</span></div>'
            f'<div><div style="color:{MUTED};font-size:.78rem;font-weight:600;text-transform:uppercase;'
            f'letter-spacing:.06em">Top hypothesis · {e(span)} · source: {e(str(h.get("source", "")))}</div>'
            f'<div class="title">{e(h["title"])}</div><div class="narr">{e(narr)}</div></div></div>')


def kill_chain(findings) -> str:
    by = defaultdict(list)
    for f in findings:
        by[f.tactic].append(f)
    cells = []
    for s in STAGES:
        fs = by.get(s)
        if fs:
            first = min(f.ts_start for f in fs)
            cells.append(f'<div class="cd-stage on">{icon(TACTIC_ICON.get(s, ""), "ic")}'
                         f'<span class="nm">{e(s)}</span><span class="ct">{len(fs)}</span>'
                         f'<span class="tm">{t12(first)}</span></div>')
        else:
            cells.append(f'<div class="cd-stage">{icon(TACTIC_ICON.get(s, ""), "ic")}'
                         f'<span class="nm">{e(s)}</span><span class="tm">not observed</span></div>')
    return '<div class="cd-chainwrap"><div class="cd-chain">' + "".join(cells) + "</div></div>"


def attack_story(findings, max_entities: int = 4) -> str:
    rows = []
    for f in sorted(findings, key=lambda f: (f.ts_start, f.id)):
        ents = []
        for k, v in list(f.labels.items())[:max_entities]:
            ents.append(tag(KIND_ICON.get(k.split(":")[0], ""), str(v)[:60]))
        rows.append(
            f'<div class="cd-ev"><span class="dot" style="background:{SEVERITY_COLORS[f.severity]}"></span>'
            f'<div class="box"><div class="hd"><span class="tm">{t12(f.ts_start)}</span>'
            f'<span>{icon(TACTIC_ICON.get(f.tactic, ""))}{e(f.tactic)}</span><span>·</span>'
            f'<span><code>{e(f.technique_id)}</code> {e(f.technique)}</span>{sev_badge(f.severity)}'
            f'<span>conf {f.confidence:.0%}</span><span>· {e(f.agent)} · {e(f.id)}</span></div>'
            f'<div class="tt">{e(f.title)}</div>{"".join(ents)}</div></div>')
    return '<div class="cd-story">' + "".join(rows) + "</div>"


def attack_matrix(findings, primary_ids: set[str]) -> str:
    """ATT&CK-navigator style matrix: one column per tactic, one tile per detected technique."""
    by = defaultdict(lambda: defaultdict(list))
    for f in findings:
        by[f.tactic][(f.technique_id, f.technique)].append(f)
    cols = []
    for s in STAGES:
        techs = by.get(s, {})
        n = sum(len(v) for v in techs.values())
        head = (f'<div class="h">{icon(TACTIC_ICON.get(s, ""))}{e(s)}<small>{n} finding{"s" if n != 1 else ""}</small></div>')
        tiles = []
        for (tid, tname), fs in sorted(techs.items(), key=lambda kv: -max(SEVERITY_RANK[f.severity] for f in kv[1])):
            sev = max((f.severity for f in fs), key=SEVERITY_RANK.get)
            in_inc = any(f.id in primary_ids for f in fs)
            tip = "&#10;".join(e(f"{f.id} {t12(f.ts_start)} {f.title}") for f in fs[:8])
            tiles.append(f'<div class="cd-tile{"" if in_inc else " sep"}" title="{tip}" '
                         f'style="background:{SEVERITY_COLORS[sev]};color:{SEV_TEXT[sev]}">'
                         f'<b>{e(tid)}</b>{e(tname)} · ×{len(fs)}</div>')
        if not tiles:
            tiles.append('<div class="cd-empty"></div>')
        cols.append(f'<div class="cd-col{"" if techs else " off"}">{head}{"".join(tiles)}</div>')
    return '<div class="cd-matrix">' + "".join(cols) + "</div>"


def legend(items: list[tuple[str, str, str]]) -> str:
    """items: (color, shape css: 'circle'|'square'|'diamond'|'triangle', label)"""
    def sw(c, shape):
        if shape == "circle":
            ring = f";box-shadow:inset 0 0 0 2px {ROSE}" if c.upper() == "#FFFFFF" else ""
            return f'<i style="background:{c};border-radius:50%{ring}"></i>'
        if shape == "diamond":
            return f'<i style="background:{c};transform:rotate(45deg) scale(.8)"></i>'
        if shape == "triangle":
            return (f'<i style="width:0;height:0;border-left:7px solid transparent;border-right:7px solid transparent;'
                    f'border-bottom:12px solid {c}"></i>')
        return f'<i style="background:{c};border-radius:2px"></i>'
    return '<div class="cd-legend">' + "".join(f"<span>{sw(c, s)}{e(lab)}</span>" for c, s, lab in items) + "</div>"


def severity_legend() -> str:
    return legend([(SEVERITY_COLORS[s], "square", s) for s in SEV_ORDER])


def check_meters(metrics: dict) -> str:
    items = [("Stage coverage", metrics["stage_coverage"], True), ("Explains serious findings", metrics["explains_serious"], True),
             ("Temporal order", metrics["temporal_consistency"], True), ("Inconsistency", metrics["inconsistency"], False)]
    out = []
    for lab, v, good_high in items:
        v = float(v)
        col = BURGUNDY if good_high else ("#B84A6C" if v > 0 else NEUTRAL)
        out.append(f'<div class="cd-check"><div class="l">{e(lab)}<b>{v:.0%}</b></div>'
                   f'<div class="m"><div style="width:{max(v, 0.02) * 100:.0f}%;background:{col}"></div></div></div>')
    out.append(f'<div class="cd-check"><div class="l">Independent agents<b>{metrics["independent_agents"]}</b></div>'
               f'<div class="m"><div style="width:{min(1, metrics["independent_agents"] / 4) * 100:.0f}%;'
               f'background:{BURGUNDY}"></div></div></div>')
    bad = metrics["invalid_citations"] + metrics.get("unknown_entities", 0)
    out.append(f'<div class="cd-check"><div class="l">Invalid citations / unknown entities<b>{metrics["invalid_citations"]}'
               f' / {metrics.get("unknown_entities", 0)}</b></div><div class="m"><div style="width:'
               f'{100 if bad else 2}%;background:{"#4A0616" if bad else NEUTRAL}"></div></div></div>')
    return '<div class="cd-checks">' + "".join(out) + "</div>"


def pipeline_svg() -> str:
    """Architecture diagram for the landing page."""
    W, H = 1000, 250
    box = lambda x, y, w, h, t, sub="", fill="#fff", stroke=BURGUNDY, tc=INK: (  # noqa: E731
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
        f'<text x="{x + w / 2}" y="{y + h / 2 - (6 if sub else -4)}" text-anchor="middle" font-size="13" '
        f'font-weight="700" fill="{tc}">{t}</text>'
        + (f'<text x="{x + w / 2}" y="{y + h / 2 + 12}" text-anchor="middle" font-size="10.5" fill="{MUTED if tc == INK else "#F7CAC9"}">{sub}</text>' if sub else ""))
    arrow = lambda x1, y1, x2, y2: (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{ROSE}" stroke-width="1.6" '  # noqa: E731
                                    f'marker-end="url(#ah)"/>')
    agents = [("Process", "exec · lineage · discovery"), ("File activity", "drop · chmod · delete"),
              ("Network", "pivot · rare peers · volume"), ("System events", "memory · visibility gaps")]
    parts = [f'<svg viewBox="0 0 {W} {H}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI, Inter, -apple-system, sans-serif">',
             f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
             f'<path d="M0,0 L10,5 L0,10 z" fill="{ROSE}"/></marker></defs>',
             box(10, 95, 120, 60, "Evidence logs", "CDM18 · gz · tar.gz", fill=BLUSH),
             arrow(130, 125, 160, 125),
             box(162, 95, 120, 60, "Orchestrator", "plan · delegate · trace", fill=BURGUNDY, tc="#fff")]
    for i, (a, sub) in enumerate(agents):
        y = 12 + i * 58
        parts += [arrow(282, 125, 318, y + 24), box(320, y, 160, 48, a + " agent", sub)]
        parts.append(arrow(480, y + 24, 520, 125))
    parts += [box(522, 95, 130, 60, "Correlation", "provenance graph", fill=BLUSH), arrow(652, 125, 680, 125),
              box(682, 70, 130, 50, "Hypothesis", "LLM or rules"), arrow(747, 120, 747, 140),
              box(682, 140, 130, 50, "Critic", "verifies every claim"), arrow(812, 165, 846, 125),
              box(848, 95, 140, 60, "Forensic report", "timeline · ATT&amp;CK · evidence", fill=BURGUNDY, tc="#fff"),
              "</svg>"]
    svg = "".join(parts)  # st.html sanitises inline SVG away, so embed it as an image
    data = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return (f'<div class="cd-card"><img alt="CyberDetective architecture" style="width:100%;display:block" '
            f'src="data:image/svg+xml;base64,{data}"/></div>')


# ------------------------------------------------------------------ Altair charts
def _base(chart: alt.Chart) -> alt.Chart:
    # padding lives inside the chart (not CSS) so Streamlit's width fitting keeps the plot inside its white card
    chart = chart.properties(padding={"left": 14, "right": 18, "top": 12, "bottom": 8})
    return chart.configure_axis(gridColor=GRID, domainColor=NEUTRAL, tickColor=NEUTRAL, labelColor=MUTED,
                                titleColor=MUTED, labelFont=FONT, titleFont=FONT, titleFontWeight=600) \
        .configure_view(strokeWidth=0).configure_legend(labelColor=INK, titleColor=MUTED, labelFont=FONT,
                                                         titleFont=FONT, orient="top", symbolSize=140,
                                                         labelFontSize=12) \
        .configure_title(font=FONT, color=INK, fontSize=14, fontWeight=600, anchor="start")


def volume_chart(minute_hist: dict, band: tuple | None = None, height: int = 230) -> alt.Chart:
    df = pd.DataFrame([{"time": pd.Timestamp(int(k) * 60, unit="s"), "events": v} for k, v in minute_hist.items()])
    area = alt.Chart(df).mark_area(color=BURGUNDY, opacity=0.18, line={"color": BURGUNDY, "strokeWidth": 1.5}).encode(
        x=alt.X("time:T", title=None, axis=alt.Axis(format="%b %d, %-I:%M %p", labelOverlap=True)),
        y=alt.Y("events:Q", title="events / minute"),
        tooltip=[alt.Tooltip("time:T", format="%Y-%m-%d %-I:%M %p", title="minute (UTC)"),
                 alt.Tooltip("events:Q", format=",")])
    layers = [area]
    if band:
        bd = pd.DataFrame([{"start": band[0].tz_convert(None), "end": band[1].tz_convert(None),
                            "label": "reconstructed incident"}])
        layers.insert(0, alt.Chart(bd).mark_rect(color=ROSE, opacity=0.22).encode(
            x="start:T", x2="end:T", tooltip=[alt.Tooltip("label:N", title=""),
                                              alt.Tooltip("start:T", format="%-I:%M:%S %p"),
                                              alt.Tooltip("end:T", format="%-I:%M:%S %p")]))
        layers.append(alt.Chart(bd).mark_text(align="right", dx=-6, color=BURGUNDY, fontWeight=600,
                                              fontSize=11).encode(x="start:T", y=alt.value(12), text="label:N"))
    return _base(alt.layer(*layers).properties(height=height).interactive(bind_y=False))


def bar_ranked(df: pd.DataFrame, cat: str, val: str, title: str, color: str = BURGUNDY, height: int | None = None,
               fmt: str = ",", log: bool = False) -> alt.Chart:
    enc = {"x2": alt.datum(1)} if log else {}  # log-scale bars must start at 1, not 0
    ch = alt.Chart(df).mark_bar(color=color, cornerRadiusEnd=4, height={"band": 0.72}).encode(
        x=alt.X(f"{val}:Q", title=None, scale=alt.Scale(type="log", domainMin=1) if log else alt.Undefined,
                axis=alt.Axis(format="~s")), **enc,
        y=alt.Y(f"{cat}:N", sort="-x", title=None, axis=alt.Axis(labelLimit=220)),
        tooltip=[alt.Tooltip(f"{cat}:N"), alt.Tooltip(f"{val}:Q", format=fmt)])
    return _base(ch.properties(height=alt.Step(height or 24), title=title))


def incident_scores_chart(scores: list[dict], top: int = 10) -> alt.Chart:
    df = pd.DataFrame(scores[:top]).reset_index(drop=True)
    df["rank"] = [f"#{i + 1}" for i in range(len(df))]
    df["kind"] = ["reconstructed incident"] + ["separate activity"] * (len(df) - 1)
    df["span"] = [f"{t12(a)} – {t12(b)}" for a, b in zip(df["start"], df["end"])]
    base = alt.Chart(df).encode(
        y=alt.Y("rank:N", sort=list(df["rank"]), title=None),
        x=alt.X("score:Q", title="chain-composition score"))
    bars = base.mark_bar(cornerRadiusEnd=4, height={"band": 0.7}).encode(
        color=alt.Color("kind:N", scale=alt.Scale(domain=["reconstructed incident", "separate activity"],
                                                  range=[BURGUNDY, NEUTRAL]), legend=alt.Legend(title=None)),
        tooltip=["rank", alt.Tooltip("score:Q", format=".1f"), "findings", "tactics", "agents", "chain_links",
                 alt.Tooltip("span:N", title="time (UTC)")])
    labels = base.transform_filter(alt.datum.rank == "#1").mark_text(align="left", dx=6, color=INK, fontWeight=700).encode(
        text=alt.Text("score:Q", format=".1f"))
    return _base((bars + labels).properties(height=alt.Step(28),
                                             title="Candidate incidents ranked by chain composition"))


def agent_severity_chart(findings) -> alt.Chart:
    rows = Counter((f.agent, f.severity) for f in findings)
    df = pd.DataFrame([{"agent": a, "severity": s, "findings": n, "order": SEVERITY_RANK[s]} for (a, s), n in rows.items()])
    ch = alt.Chart(df).mark_bar(stroke=BLUSH, strokeWidth=2, height={"band": 0.65}).encode(
        y=alt.Y("agent:N", title=None, sort=[a for a in AGENT_ORDER if a in set(df["agent"])],
                axis=alt.Axis(labelLimit=240)),
        x=alt.X("sum(findings):Q", title="findings", axis=alt.Axis(tickMinStep=1)),
        color=alt.Color("severity:N", scale=alt.Scale(domain=SEV_ORDER, range=[SEVERITY_COLORS[s] for s in SEV_ORDER]),
                        legend=None),  # an HTML legend (severity_legend) sits above the chart; it never clips
        order=alt.Order("order:Q", sort="descending"),
        tooltip=["agent", "severity", "findings"])
    return _base(ch.properties(height=alt.Step(40), title="Findings by agent and severity"))


def tactic_chart(findings) -> alt.Chart:
    c = Counter(f.tactic for f in findings)
    df = pd.DataFrame([{"tactic": t, "findings": c[t]} for t in STAGES if c.get(t)])
    ch = alt.Chart(df).mark_bar(color=BURGUNDY, cornerRadiusEnd=4, height={"band": 0.65}).encode(
        y=alt.Y("tactic:N", sort=list(df["tactic"]), title=None, axis=alt.Axis(labelLimit=240)),
        x=alt.X("findings:Q", title="findings", axis=alt.Axis(tickMinStep=1)),
        tooltip=["tactic", "findings"])
    return _base(ch.properties(height=alt.Step(34), title="Findings per ATT&CK tactic (kill-chain order)"))


SEV_SCALE = alt.Scale(domain=SEV_ORDER, range=[SEVERITY_COLORS[s] for s in SEV_ORDER])


def chrono_numbers(findings) -> dict[str, int]:
    """1, 2, 3 … in time order: the same numbers label a finding in every timeline view."""
    return {f.id: i + 1 for i, f in enumerate(sorted(findings, key=lambda f: (f.ts_start, f.id)))}


def _naive(ts) -> pd.Timestamp:
    t = pd.Timestamp(ts)
    return t.tz_convert(None) if t.tzinfo else t


def _padded(lo, hi, frac: float = 0.05, min_minutes: int = 10):
    span = max(hi - lo, pd.Timedelta(minutes=min_minutes))
    return lo - span * frac, hi + span * frac


def _time_x(field: str, lo, hi) -> alt.X:
    """Time axis: date once in the title, 12-hour clock on the ticks (dates on the ticks only across midnight)."""
    lo, hi = _naive(lo), _naive(hi)
    same_day = lo.date() == hi.date()
    title = f"Time (UTC) · {lo:%A, %B} {lo.day}, {lo.year}" if same_day else "Time (UTC)"
    return alt.X(field, title=title, scale=alt.Scale(domain=[lo, hi]),
                 axis=alt.Axis(format="%-I:%M %p" if same_day else "%b %d, %-I:%M %p", labelOverlap=True,
                               tickCount=8, gridDash=[2, 3], domain=False, ticks=False, labelPadding=8,
                               titlePadding=12, labelFontSize=11.5))


LANE_PX = 64  # height of one swimlane


def _lane_y(order: list[str], field: str = "y") -> alt.Y:
    """Numeric lane axis (0 = top lane) labelled with the lane names: exact control over where every mark sits."""
    return alt.Y(f"{field}:Q", title=None, scale=alt.Scale(domain=[len(order) - 0.5, -0.5], nice=False, zero=False),
                 axis=alt.Axis(values=list(range(len(order))), labelExpr=f"{json.dumps(order)}[datum.value]",
                               grid=False, domain=False, ticks=False, labelFontSize=12.5, labelColor=INK,
                               labelFontWeight=600, labelPadding=12, labelLimit=260, labelBaseline="middle"))


def _lane_bands(order: list[str]) -> alt.Chart:
    # literal colours (scale=None) so the bands never share a colour scale with the severity marks
    rows = [{"y0": i - 0.5, "y1": i + 0.5, "fill": BLUSH if i % 2 == 0 else "#FFFFFF"} for i in range(len(order))]
    return alt.Chart(pd.DataFrame(rows)).mark_rect().encode(
        y=_lane_y(order, "y0"), y2="y1:Q", fill=alt.Fill("fill:N", scale=None))


def _dodge(df: pd.DataFrame, span: pd.Timedelta, offsets=(0.0, -0.33, 0.33), plot_px: int = 440) -> list[float]:
    """Lane-relative offsets so dots close in time on the same lane do not cover each other. Two dots may share a
    row only if they are at least (their radii + 4 px) apart, assuming a plot about `plot_px` wide."""
    per_px = span / plot_px
    diam = (df["size"] / 3.1416) ** 0.5 * 2
    dy = [0.0] * len(df)
    for _, grp in df.reset_index(drop=True).groupby("lane", sort=False):
        last: dict[float, tuple] = {}
        for i in grp["time"].sort_values().index:
            t, d = df["time"].iloc[i], diam.iloc[i]
            free = [o for o in offsets if o not in last or t - last[o][0] >= per_px * ((last[o][1] + d) / 2 + 4)]
            o = free[0] if free else min(offsets, key=lambda o: last[o][0])
            last[o], dy[i] = (t, d), o
    return dy


def _numbered_dots(df: pd.DataFrame, tooltip: list, y: alt.Y) -> alt.LayerChart:
    """Severity-coloured dots carrying their time-order number; hollow = separate activity."""
    rec = alt.datum.incident == "reconstructed"
    base = alt.Chart(df).encode(x="time:T", y=y)
    dots = base.mark_point(shape="circle", filled=True, strokeWidth=2, opacity=1).encode(
        size=alt.Size("size:Q", scale=None),
        fill=alt.condition(rec, alt.Fill("severity:N", scale=SEV_SCALE, legend=None), alt.value("#FFFFFF")),
        stroke=alt.condition(rec, alt.value("#FFFFFF"), alt.Stroke("severity:N", scale=SEV_SCALE, legend=None)),
        tooltip=tooltip)
    nums = base.mark_text(fontSize=10, fontWeight=700, baseline="middle", align="center").encode(
        text="n:N", color=alt.Color("ink:N", scale=None), tooltip=tooltip)
    return dots + nums


def _num_label(ns: list[int]) -> str:
    ns = sorted(ns)
    if len(ns) == 1:
        return str(ns[0])
    if ns[-1] - ns[0] == len(ns) - 1:
        return f"{ns[0]}–{ns[-1]}"
    return ",".join(map(str, ns)) if len(ns) <= 3 else f"{ns[0]}…{ns[-1]}"


def _num_frame(findings, nums: dict, primary_ids: set[str], lane_of,
               merge: pd.Timedelta = pd.Timedelta(seconds=1)) -> pd.DataFrame:
    """One row per dot. Findings on the same lane that start within `merge` of each other share one dot,
    labelled e.g. '5–7' (details in its tooltip and in the numbered list)."""
    per_lane: dict[str, list] = defaultdict(list)
    for f in findings:
        for lane in lane_of(f):
            per_lane[lane].append(f)
    groups = []
    for lane, fs in per_lane.items():
        cur: list = []
        for f in sorted(fs, key=lambda f: (f.ts_start, nums[f.id])):
            if cur and f.ts_start - cur[0].ts_start > merge:
                groups.append((lane, cur))
                cur = []
            cur.append(f)
        groups.append((lane, cur))
    rows = []
    for lane, fs in groups:
        fs = sorted(fs, key=lambda f: nums[f.id])
        sev = max((f.severity for f in fs), key=SEVERITY_RANK.get)
        rec = any(f.id in primary_ids for f in fs)
        label = _num_label([nums[f.id] for f in fs])
        diameter = max(21.0, 5.4 * len(label) + 8)         # circle grows to fit its label
        rows.append({"lane": lane, "time": _naive(min(f.ts_start for f in fs)),
                     "end": max(_naive(f.ts_end) for f in fs), "n": label, "size": round(3.1416 * (diameter / 2) ** 2),
                     "finding": " | ".join(f"{f.id} {f.title}" for f in fs),
                     "stage": ", ".join(dict.fromkeys(f.tactic for f in fs)),
                     "technique": ", ".join(dict.fromkeys(f"{f.technique_id} {f.technique}" for f in fs)),
                     "severity": sev, "confidence": max(f.confidence for f in fs),
                     "incident": "reconstructed" if rec else "separate",
                     "ink": "#FFFFFF" if rec and sev != "low" else INK,
                     "entities": ", ".join(dict.fromkeys(v for f in fs for v in list(f.labels.values())[:4]))[:300],
                     "evidence": sum(len(f.evidence_ids) for f in fs)})
    return pd.DataFrame(rows)


def _titled(chart, title: str, subtitle: list[str], n_lanes: int):
    # Streamlit fits the whole chart (title, subtitle, axis) into `height`, so add that chrome on top of the lanes
    return _base(chart.properties(height=n_lanes * LANE_PX + 112 + 16 * len(subtitle), title=alt.TitleParams(
        title, subtitle=subtitle, subtitleColor=MUTED, subtitleFontSize=12, subtitlePadding=6)).interactive(bind_y=False))


def timeline_chart(findings, primary_ids: set[str], stage_order: list[str], nums: dict | None = None):
    """Swimlane per ATT&CK stage; each finding is a numbered dot (time order), its duration a soft bar."""
    nums = nums or chrono_numbers(findings)
    lo, hi = _padded(min(_naive(f.ts_start) for f in findings), max(_naive(f.ts_end) for f in findings))
    df = _num_frame(findings, nums, primary_ids, lambda f: [f.tactic], merge=(hi - lo) * 0.012)
    order = [s for s in stage_order if s in set(df["lane"])]
    idx = {s: i for i, s in enumerate(order)}
    df["y"] = [idx[l] + d for l, d in zip(df["lane"], _dodge(df, hi - lo))]
    y = _lane_y(order)
    long = df[df["end"] - df["time"] > (hi - lo) * 0.004]
    spans = alt.Chart(long).mark_rule(strokeWidth=8, strokeCap="round", opacity=0.3).encode(
        x=_time_x("time:T", lo, hi), x2="end:T", y=y, color=alt.Color("severity:N", scale=SEV_SCALE, legend=None))
    tip = [alt.Tooltip("n:N", title="#"), "finding", "stage", "technique", "severity",
           alt.Tooltip("confidence:Q", format=".0%"), "entities", alt.Tooltip("evidence:Q", title="evidence records"),
           alt.Tooltip("time:T", format="%Y-%m-%d %-I:%M:%S %p", title="start (UTC)"),
           alt.Tooltip("end:T", format="%-I:%M:%S %p", title="end (UTC)")]
    anchor = alt.Chart(df).mark_point(opacity=0).encode(x=_time_x("time:T", lo, hi), y=y)
    chart = _titled(alt.layer(_lane_bands(order), anchor, spans, _numbered_dots(df, tip, y)),
                    "Attack timeline by stage",
                    ["Each dot is one finding, numbered in time order (key below). Colour = severity; "
                     "soft bar = how long it lasted.", "Scroll to zoom, drag to pan, double-click to reset."],
                    len(order))
    return chart, df.drop(columns=["y", "ink"])


def timeline_list(findings, nums: dict, primary_ids: set[str]) -> str:
    """The key to the numbered dots: one line per finding, in time order."""
    items = []
    for f in sorted(findings, key=lambda f: nums[f.id]):
        rec = f.id in primary_ids
        sev = SEVERITY_COLORS[f.severity]
        badge = (f"background:{sev};color:{SEV_TEXT[f.severity]};border-color:{sev}" if rec
                 else f"background:#fff;color:{INK};border-color:{sev}")
        items.append(f'<div class="it"><span class="no" style="{badge}">{nums[f.id]}</span><div>'
                     f'<div class="hd"><b>{t12(f.ts_start)}</b> · {icon(TACTIC_ICON.get(f.tactic, ""))}{e(f.tactic)}'
                     f' · <code>{e(f.technique_id)}</code>{"" if rec else " · separate activity"}</div>'
                     f'<div class="tt">{e(f.title)}</div></div></div>')
    return '<div class="cd-tlist">' + "".join(items) + "</div>"


def process_lanes(store, findings, nums: dict | None = None, primary_ids: set[str] | None = None,
                  pad_min: int = 6) -> alt.Chart | None:
    """One lane per process in the incident: lifetime bar, key system-call ticks, numbered finding dots,
    dashed parent → child links, and the incident window shaded."""
    nums = nums or chrono_numbers(findings)
    primary_ids = primary_ids if primary_ids is not None else {f.id for f in findings}
    procs: dict[str, str] = {}
    for f in sorted(findings, key=lambda f: f.ts_start):
        for k, v in f.labels.items():
            if k.startswith("proc:"):
                procs.setdefault(k[5:], v)
    if not procs:
        return None
    inc_lo, inc_hi = min(f.ts_start for f in findings), max(f.ts_end for f in findings)
    lo, hi = inc_lo - pd.Timedelta(minutes=pad_min), inc_hi + pd.Timedelta(minutes=pad_min)
    info = {u: store.proc(u) for u in procs}
    life = {}
    for uuid in procs:
        p = info[uuid]
        life[uuid] = (ts_of(p["first_ts"]) if p and p["first_ts"] else lo, ts_of(p["last_ts"]) if p and p["last_ts"] else hi)
    order_u = sorted(procs, key=lambda u: max(life[u][0], lo))
    order = [procs[u] for u in order_u]
    idx = {procs[u]: i for i, u in enumerate(order_u)}
    lanes, ticks, links = [], [], []
    for uuid in order_u:
        label, (s, t), p = procs[uuid], life[uuid], info[uuid]
        lanes.append({"lane": label, "y": idx[label], "start": _naive(max(s, lo)), "end": _naive(min(t, hi)),
                      "seen": f"{dt12(s)} → {dt12(t) if t.date() != s.date() else t12(t)}",
                      "events": int(p["n_events"]) if p and p["n_events"] else 0,
                      "started": "before this view" if s < lo else t12(s)})
        seen = set()
        for r in store.events("subject=? AND ts BETWEEN ? AND ?", (uuid, int(lo.value), int(hi.value)), cols="ts, type"):
            key = (r["ts"] // 10**9, r["type"])
            if key not in seen and len(seen) < 1500:
                seen.add(key)
                ticks.append({"lane": label, "y0": idx[label] - 0.17, "y1": idx[label] + 0.17,
                              "time": _naive(ts_of(r["ts"])), "event": r["type"]})
        parent = p["parent"] if p else None
        if parent in procs and parent != uuid and s >= lo:
            links.append({"y0": idx[procs[parent]], "y1": idx[label], "time": _naive(s),
                          "link": f"{procs[parent]} → {label}"})
    y = _lane_y(order)
    x = _time_x("start:T", lo, hi)
    band = alt.Chart(pd.DataFrame([{"a": _naive(inc_lo), "b": _naive(inc_hi)}])).mark_rect(
        color=ROSE, opacity=0.09).encode(x=_time_x("a:T", lo, hi), x2="b:T")
    bars = alt.Chart(pd.DataFrame(lanes)).mark_rule(strokeWidth=22, strokeCap="round", color="#F4D3DC").encode(
        y=y, x=x, x2="end:T",
        tooltip=[alt.Tooltip("lane:N", title="process"), alt.Tooltip("seen:N", title="lifetime in the log"),
                 alt.Tooltip("started:N", title="started"), alt.Tooltip("events:Q", format=",", title="events")])
    layers = [_lane_bands(order), band, bars]
    if ticks:
        layers.append(alt.Chart(pd.DataFrame(ticks)).mark_rule(strokeWidth=1.2, color=ROSE, opacity=0.4).encode(
            x="time:T", y=_lane_y(order, "y0"), y2="y1:Q",
            tooltip=[alt.Tooltip("lane:N", title="process"), "event",
                     alt.Tooltip("time:T", format="%-I:%M:%S %p", title="time (UTC)")]))
    if links:
        layers.append(alt.Chart(pd.DataFrame(links)).mark_rule(strokeDash=[4, 3], color=MUTED, strokeWidth=1.6).encode(
            x="time:T", y=_lane_y(order, "y0"), y2="y1:Q",
            tooltip=[alt.Tooltip("link:N", title="parent → child"),
                     alt.Tooltip("time:T", format="%-I:%M:%S %p", title="started")]))
    # each finding sits on the process that performed it (the first process it names)
    df = _num_frame(findings, nums, primary_ids,
                    lambda f: [v for k, v in f.labels.items() if k.startswith("proc:")][:1])
    df["y"] = [idx[l] + d for l, d in zip(df["lane"], _dodge(df, hi - lo))]
    tip = [alt.Tooltip("n:N", title="#"), alt.Tooltip("lane:N", title="process"), "finding", "technique",
           "severity", alt.Tooltip("time:T", format="%-I:%M:%S %p", title="time (UTC)")]
    layers.append(_numbered_dots(df, tip, y))
    return _titled(alt.layer(*layers), "Process activity",
                   ["Bar = process alive · thin ticks = its key system calls · dashed line = parent started child · "
                    "shaded = incident window.",
                    "Numbered dots = findings (same numbers as above), on the process that performed them."],
                   len(order))


def hypotheses_chart(hyps: list[dict]) -> alt.Chart:
    df = pd.DataFrame([{"hypothesis": f"H{i + 1}. " + (h["title"][:70] + ("…" if len(h["title"]) > 70 else "")),
                        "final": h["final_confidence"], "stated": h["stated_confidence"],
                        "evidence": h["evidence_score"], "verdict": h["verdict"]} for i, h in enumerate(hyps)])
    y = alt.Y("hypothesis:N", sort=list(df["hypothesis"]), title=None, axis=alt.Axis(labelLimit=420))
    bars = alt.Chart(df).mark_bar(cornerRadiusEnd=4, height={"band": 0.6}).encode(
        y=y, x=alt.X("final:Q", title="confidence after critique", scale=alt.Scale(domain=[0, 1]),
                     axis=alt.Axis(format="%")),
        color=alt.Color("verdict:N", scale=alt.Scale(domain=list(VERDICT_STYLE), range=[v[0] for v in VERDICT_STYLE.values()]),
                        legend=alt.Legend(title="verdict")),
        tooltip=["hypothesis", "verdict", alt.Tooltip("final:Q", format=".0%", title="final"),
                 alt.Tooltip("stated:Q", format=".0%", title="stated by generator (not counted)"),
                 alt.Tooltip("evidence:Q", format=".0%", title="evidence score")])
    ticks = alt.Chart(df).mark_tick(color=INK, thickness=2, size=22).encode(
        y=y, x="stated:Q", tooltip=[alt.Tooltip("stated:Q", format=".0%", title="stated by generator (not counted)")])
    return _base((bars + ticks).properties(height=alt.Step(48),
                                            title="Hypotheses — bar: confidence after critique · tick: generator's own claim"))


def eval_chart(entity_level: dict) -> alt.Chart:
    rows = []
    for k, v in entity_level.items():
        for m, key in (("precision", "precision"), ("recall", "recall"), ("F1", "f1")):
            if isinstance(v.get(key), (int, float)):
                rows.append({"set": k.replace("_", " "), "metric": m, "value": v[key]})
    df = pd.DataFrame(rows)
    ch = alt.Chart(df).mark_bar(cornerRadiusEnd=3, stroke=BLUSH, strokeWidth=2).encode(
        x=alt.X("set:N", title=None, sort=list(dict.fromkeys(df["set"])), axis=alt.Axis(labelAngle=0)),
        xOffset=alt.XOffset("metric:N", sort=["precision", "recall", "F1"]),
        y=alt.Y("value:Q", title=None, scale=alt.Scale(domain=[0, 1]), axis=alt.Axis(format="%")),
        color=alt.Color("metric:N", sort=["precision", "recall", "F1"],
                        scale=alt.Scale(domain=["precision", "recall", "F1"], range=["#A3264B", "#2F6FA8", "#C17A12"]),
                        legend=alt.Legend(title=None)),
        tooltip=["set", "metric", alt.Tooltip("value:Q", format=".3f")])
    return _base(ch.properties(height=320, title="Entity-level precision / recall / F1 vs official IoCs"))
