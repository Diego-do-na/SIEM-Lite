import json
import re
import shutil

import boto3
import pytest
from moto import mock_aws

REPORT = {
    'version': 1, 'periodStart': '2026-03-04', 'periodEnd': '2026-03-10', 'generatedAt': '2026-03-10T07:00:00Z',
    'total': 1234, 'bySeverity': {'CRITICAL': 3, 'HIGH': 40, 'MEDIUM': 300, 'LOW': 891},
    'topIps': [{'ip': '203.0.113.9', 'count': 12}],
    'topTechniques': [{'id': 'T1562.008', 'name': 'Disable or Modify Cloud Logs', 'count': 9}],
    'narrative': {'overview': 'Overview text.', 'patterns': 'Patterns text.', 'recommendation': 'Recommendation text.'},
    'model': 'us.anthropic.claude-sonnet-4-6',
}


@pytest.mark.parametrize('raw, expected', [
    ('plain text', 'plain text'),
    ('a\\b', r'a\textbackslash{}b'),
    ('{x}', r'\{x\}'),
    ('$5 & 50% #1', r'\$5 \& 50\% \#1'),
    ('snake_case', r'snake\_case'),
    ('a^b~c', r'a\textasciicircum{}b\textasciitilde{}c'),
    # The braces added by one escape are not escaped again
    ('\\{', r'\textbackslash{}\{'),
    ('line one\nline  two', 'line one line two'),
    ('\u201cquoted\u201d \u2014 dash', '"quoted" -- dash'),
    ('smile \U0001F600', 'smile ?'),
    ('caf\u00e9', 'caf\u00e9'),
    ('bell\x07', 'bell'),
    (None, ''),
    (42, '42'),
])
def test_latex_escape(report_renderer, raw, expected):
    assert report_renderer.latex_escape(raw) == expected


def test_escaped_text_contains_no_active_latex_characters(report_renderer):
    out = report_renderer.latex_escape('\\ { } $ & # ^ _ % ~')
    # Remove every escape sequence; nothing special may be left over
    stripped = re.sub(r'\\(textbackslash\{\}|textasciicircum\{\}|textasciitilde\{\}|[{}$&#_%])', '', out)
    assert not re.search(r'[\\{}$&#^_%~]', stripped)


def test_template_is_rendered_with_every_placeholder_replaced(report_renderer):
    tex = report_renderer.render_tex(REPORT)
    assert not re.search(r'@@[A-Z_]+@@', tex)
    assert '2026-03-04 to 2026-03-10' in tex
    assert r'1\,234' in tex
    assert 'Recommendation text.' in tex
    assert r'\texttt{203.0.113.9}' in tex
    assert 'T1562.008' in tex and 'Disable or Modify Cloud Logs' in tex
    assert 'us.anthropic.claude-sonnet-4-6' in tex


def test_report_text_cannot_inject_latex(report_renderer):
    report = json.loads(json.dumps(REPORT))
    report['narrative']['overview'] = r'\input{/etc/passwd} \write18{id} @@TOTAL@@'
    tex = report_renderer.render_tex(report)
    assert r'\input{' not in tex.replace(r'\textbackslash{}input\{', '')
    assert r'\textbackslash{}input\{/etc/passwd\}' in tex
    # A placeholder written inside the data stays text: values are not scanned a second time
    assert '@@TOTAL@@' in tex


def test_empty_week_renders(report_renderer):
    report = dict(REPORT, total=0, bySeverity={}, topIps=[], topTechniques=[], model=None,
                  narrative={'overview': 'No incidents.', 'patterns': '', 'recommendation': ''})
    tex = report_renderer.render_tex(report)
    assert not re.search(r'@@[A-Z_]+@@', tex)
    assert 'No source IPs this week.' in tex
    assert 'No techniques this week.' in tex
    assert 'Not available.' in tex


def test_unknown_placeholder_is_an_error(report_renderer):
    with pytest.raises(KeyError):
        report_renderer.render_template('Hello @@NOPE@@', {})


def test_only_report_json_keys_are_rendered(report_renderer):
    event = {'Records': [
        {'s3': {'bucket': {'name': 'b'}, 'object': {'key': 'reports/2026-03-10/report.json'}}},
        {'s3': {'bucket': {'name': 'b'}, 'object': {'key': 'reports/2026-03-10/report.pdf'}}},
        {'s3': {'bucket': {'name': 'b'}, 'object': {'key': 'reports/../x/report.json'}}},
        {'s3': {'bucket': {'name': 'b'}, 'object': {'key': 'build-src/report.json'}}},
    ]}
    assert list(report_renderer.keys_from_event(event)) == [('b', 'reports/2026-03-10/report.json')]


def test_failure_is_re_raised_so_the_retry_applies(report_renderer, monkeypatch):
    def boom(bucket, key):
        raise RuntimeError('latex failed')

    monkeypatch.setattr(report_renderer, 'render_one', boom)
    event = {'Records': [{'s3': {'bucket': {'name': 'b'}, 'object': {'key': 'reports/2026-03-10/report.json'}}}]}
    with pytest.raises(RuntimeError):
        report_renderer.lambda_handler(event, None)


def test_pdf_is_written_next_to_the_json_with_the_pdf_content_type(report_renderer, monkeypatch, tmp_path):
    # The compiler is replaced: this checks the plumbing, not LaTeX
    def fake_compile(tex, workdir):
        pdf = tmp_path / 'report.pdf'
        pdf.write_bytes(b'%PDF-fake')
        return pdf

    with mock_aws():
        s3 = boto3.client('s3')
        s3.create_bucket(Bucket='reports-bucket')
        s3.put_object(Bucket='reports-bucket', Key='reports/2026-03-10/report.json', Body=json.dumps(REPORT))
        monkeypatch.setattr(report_renderer, 's3', s3)
        monkeypatch.setattr(report_renderer, 'compile_pdf', fake_compile)

        event = {'Records': [{'s3': {'bucket': {'name': 'reports-bucket'}, 'object': {'key': 'reports/2026-03-10/report.json'}}}]}
        assert report_renderer.lambda_handler(event, None)['rendered'] == 1

        head = s3.head_object(Bucket='reports-bucket', Key='reports/2026-03-10/report.pdf')
        assert head['ContentType'] == 'application/pdf'


@pytest.mark.skipif(shutil.which('pdflatex') is None, reason='pdflatex is not installed')
def test_template_compiles_to_a_pdf(report_renderer, tmp_path):
    pdf = report_renderer.compile_pdf(report_renderer.render_tex(REPORT), str(tmp_path))
    assert pdf.read_bytes().startswith(b'%PDF')
