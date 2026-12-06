import os
import re
import json
import shutil
import logging
import tempfile
import subprocess
from pathlib import Path
from urllib.parse import unquote_plus

import boto3

try:
    # Copied into the image next to this file (see the Dockerfile). The renderer still works without it
    from shared import metrics
except ImportError:
    metrics = None

s3 = boto3.client('s3')

logger = logging.getLogger()
logger.setLevel(logging.INFO)

TEMPLATE_PATH = Path(__file__).resolve().parent / 'template' / 'report.tex'
LATEX_TIMEOUT_SECONDS = 40
LOG_TAIL_LINES = 30
KEY_PATTERN = re.compile(r'^reports/\d{4}-\d{2}-\d{2}/report\.json$')
PLACEHOLDER = re.compile(r'@@([A-Z_]+)@@')

LATEX_SPECIAL = {
    '\\': r'\textbackslash{}',
    '{': r'\{',
    '}': r'\}',
    '$': r'\$',
    '&': r'\&',
    '#': r'\#',
    '^': r'\textasciicircum{}',
    '_': r'\_',
    '%': r'\%',
    '~': r'\textasciitilde{}',
}

# Typographic characters the model likes to write; plain equivalents work with any font
TYPOGRAPHY = {
    '‘': "'", '’': "'", '“': '"', '”': '"',
    '–': '-', '—': '--', '…': '...', ' ': ' ', '•': '-',
}


def latex_escape(value):
    # One pass over the characters, so an escape that was just added is never escaped again
    text = '' if value is None else str(value)
    out = []
    for ch in text:
        ch = TYPOGRAPHY.get(ch, ch)
        for part in ch:
            if part in LATEX_SPECIAL:
                out.append(LATEX_SPECIAL[part])
            elif part in '\n\r\t':
                out.append(' ')
            elif ord(part) < 32 or ord(part) == 127:
                continue
            elif ord(part) > 0x17F:
                # Outside what the T1 fonts can print (emoji, other scripts): a placeholder instead of a LaTeX error
                out.append('?')
            else:
                out.append(part)
    return re.sub(r' {2,}', ' ', ''.join(out)).strip()


def text_or_dash(value):
    escaped = latex_escape(value)
    return escaped if escaped else r'\textcolor{muted}{Not available.}'


def number(value):
    try:
        return f"{int(value):,}".replace(',', r'\,')
    except (TypeError, ValueError):
        return '0'


def ip_rows(items):
    rows = [
        f"    {i} & \\texttt{{{latex_escape(item.get('ip'))}}} & {number(item.get('count'))} \\\\"
        for i, item in enumerate(items or [], start=1)
    ]
    return '\n'.join(rows) or r'    \multicolumn{3}{@{}l}{\color{muted}No source IPs this week.} \\'


def technique_rows(items):
    rows = [
        f"    {i} & \\texttt{{{latex_escape(item.get('id'))}}} & {latex_escape(item.get('name')) or '--'} & {number(item.get('count'))} \\\\"
        for i, item in enumerate(items or [], start=1)
    ]
    return '\n'.join(rows) or r'    \multicolumn{4}{@{}l}{\color{muted}No techniques this week.} \\'


def build_values(report):
    narrative = report.get('narrative') or {}
    severity = report.get('bySeverity') or {}
    return {
        'PERIOD': f"{latex_escape(report.get('periodStart'))} to {latex_escape(report.get('periodEnd'))}",
        'GENERATED': latex_escape(report.get('generatedAt')),
        'TOTAL': number(report.get('total')),
        'CRITICAL': number(severity.get('CRITICAL')),
        'HIGH': number(severity.get('HIGH')),
        'MEDIUM': number(severity.get('MEDIUM')),
        'LOW': number(severity.get('LOW')),
        'OVERVIEW': text_or_dash(narrative.get('overview')),
        'PATTERNS': text_or_dash(narrative.get('patterns')),
        'RECOMMENDATION': text_or_dash(narrative.get('recommendation')),
        'IP_ROWS': ip_rows(report.get('topIps')),
        'TECH_ROWS': technique_rows(report.get('topTechniques')),
        'MODEL': latex_escape(report.get('model')) or 'none (no incidents)',
    }


def render_template(template, values):
    # A single pass: text inserted for one placeholder is never scanned for another one
    def replace(match):
        name = match.group(1)
        if name not in values:
            raise KeyError(f"template placeholder without a value: {name}")
        return values[name]

    return PLACEHOLDER.sub(replace, template)


def render_tex(report):
    return render_template(TEMPLATE_PATH.read_text(encoding='utf-8'), build_values(report))


def compile_pdf(tex, workdir):
    # Twice, so that references and the page layout settle
    source = Path(workdir) / 'report.tex'
    source.write_text(tex, encoding='utf-8')
    env = dict(os.environ, HOME=str(workdir), TEXMFVAR=str(Path(workdir) / 'texmf-var'), TEXMFCONFIG=str(Path(workdir) / 'texmf-config'))
    command = ['pdflatex', '-interaction=nonstopmode', '-halt-on-error', '-no-shell-escape', '-output-directory', str(workdir), str(source)]
    for _ in range(2):
        subprocess.run(command, cwd=workdir, env=env, timeout=LATEX_TIMEOUT_SECONDS, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return Path(workdir) / 'report.pdf'


def log_tail(workdir):
    # What LaTeX says about its own failure; the report text only shows up in a few quoted lines of it
    try:
        lines = (Path(workdir) / 'report.log').read_text(encoding='utf-8', errors='replace').splitlines()
        return '\n'.join(lines[-LOG_TAIL_LINES:])
    except OSError:
        return '(no LaTeX log)'


def keys_from_event(event):
    for record in event.get('Records', []):
        bucket = record['s3']['bucket']['name']
        key = unquote_plus(record['s3']['object']['key'])
        # Only reports/<date>/report.json; anything else (the notification filter should prevent it) is ignored
        if KEY_PATTERN.match(key):
            yield bucket, key


def render_one(bucket, key):
    report = json.loads(s3.get_object(Bucket=bucket, Key=key)['Body'].read())
    tex = render_tex(report)

    workdir = tempfile.mkdtemp(prefix='report-', dir='/tmp')
    try:
        try:
            pdf = compile_pdf(tex, workdir)
        except Exception as e:
            logger.error(f"LaTeX compilation failed: {type(e).__name__}\n{log_tail(workdir)}")
            raise
        s3.put_object(
            Bucket=bucket,
            Key=key[:-len('report.json')] + 'report.pdf',
            Body=pdf.read_bytes(),
            ContentType='application/pdf'
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def lambda_handler(event, context):
    try:
        rendered = 0
        for bucket, key in keys_from_event(event):
            render_one(bucket, key)
            rendered += 1
        logger.info(f"Rendered {rendered} report(s)")
        return {"statusCode": 200, "rendered": rendered}
    except Exception as e:
        logger.error(f"Report rendering failed: {type(e).__name__}")
        if metrics:
            metrics.emit_error('report_renderer')
        # Re-raised on purpose: the async retries and then the dead-letter queue apply
        raise
