"""Proof engine tests: each oracle, and the false-positive guard it exists for."""

import pytest

from sentinel_dast.core.proof import (
    Response,
    boolean_proof,
    is_escaped,
    locate_reflection,
    marker_proof,
    reflection_proof,
    regex_proof,
    similarity,
    time_proof,
)


class TestReflectionProof:
    def test_markup_unescaped_in_html_body_is_proven(self):
        proof = reflection_proof("<p>hi</p><script>alert(1)</script>", "<script>alert(1)</script>")
        assert proof.proven
        assert proof.evidence["context"] == "html"

    def test_escaped_markup_is_not_proven(self):
        body = "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>"
        proof = reflection_proof(body, "<script>alert(1)</script>")
        assert not proof.proven
        assert "escaped" in proof.note

    def test_markup_inside_a_js_string_needs_a_break_out(self):
        body = '<script>var x = "<script>alert(1)</script>";</script>'
        assert reflection_proof(body, "<script>alert(1)</script>").confidence < 0.7

    def test_quote_break_in_attribute_is_proven(self):
        payload = '" onmouseover="alert(1)'
        body = f'<img src="x" alt="{payload}">'
        proof = reflection_proof(body, payload, context="attribute_double_quote")
        assert proof.proven

    def test_escaped_quote_in_attribute_is_not_a_breakout(self):
        payload = '" onmouseover="alert(1)'
        body = '<img alt="&quot; onmouseover=&quot;alert(1)">'
        proof = reflection_proof(body, payload, context="attribute_double_quote")
        assert not proof.proven

    def test_javascript_uri_in_body_text_proves_nothing(self):
        proof = reflection_proof("<p>javascript:alert(1)</p>", "javascript:alert(1)", context="url")
        assert not proof.proven

    def test_javascript_uri_in_href_is_proven(self):
        body = '<a href="javascript:alert(1)">go</a>'
        proof = reflection_proof(body, "javascript:alert(1)", context="url")
        assert proof.proven

    def test_payload_already_in_baseline_is_ignored(self):
        baseline = Response(200, "<footer><script>alert(1)</script></footer>")
        body = "<footer><script>alert(1)</script></footer><p>x</p>"
        proof = reflection_proof(body, "<script>alert(1)</script>", baseline=baseline)
        assert not proof.proven

    def test_locate_reflection_classifies_sinks(self):
        assert locate_reflection("<p>x</p>", "x")[1] == "html"
        assert locate_reflection('<a href="x">', "x")[1] == "attribute_double_quote"
        assert locate_reflection("<script>var a='x'</script>", "x")[1] in {"script", "attribute_single_quote"}
        assert locate_reflection("<!-- x -->", "x")[1] == "comment"
        assert locate_reflection("<style>x</style>", "x")[1] == "style"
        assert locate_reflection("nothing", "x") == (-1, "not_found")

    def test_is_escaped_detects_entity_encoding(self):
        assert is_escaped("<p>&lt;b&gt;</p>", "<b>")
        assert not is_escaped("<p><b></b></p>", "<b>")


class TestMarkerAndRegex:
    def test_marker_must_be_absent_from_baseline(self):
        assert marker_proof("49", ["49"], baseline=Response(200, "no")).proven
        assert not marker_proof("49", ["49"], baseline=Response(200, "49")).proven

    def test_regex_proof_reports_the_match(self):
        proof = regex_proof("uid=0(root) gid=0(root)", r"uid=\d+\([^)]+\)")
        assert proof.proven
        assert proof.evidence["match"].startswith("uid=0")

    def test_regex_match_in_baseline_is_not_proof(self):
        baseline = Response(200, "Warning: mysql_fetch_assoc() expects parameter 1")
        proof = regex_proof("Warning: mysql_fetch_assoc() expects parameter 1", "mysql_fetch_assoc", baseline=baseline)
        assert not proof.proven

    def test_bad_regex_does_not_raise(self):
        assert not regex_proof("body", "([unclosed").proven


class TestBooleanProof:
    def test_false_variant_diverging_from_true_is_proven(self):
        baseline = Response(200, "<table><tr>row</tr></table>")
        true_response = Response(200, "<table><tr>row</tr></table>")
        false_response = Response(200, "<table></table>")
        result = boolean_proof(true_response, false_response, baseline=baseline)
        assert result.proof.proven
        assert result.proof.evidence["gap_false"] > result.proof.evidence["gap_true"]

    def test_identical_variants_are_not_proven(self):
        baseline = Response(200, "<table><tr>row</tr></table>")
        result = boolean_proof(baseline, baseline, baseline=baseline)
        assert not result.proof.proven

    def test_login_bypass_flip_is_proven_by_status(self):
        """A 401 -> 200 flip with a different body is proof even on short JSON."""
        control = Response(401, '{"error":"invalid"}')
        true_response = Response(200, '{"token":"abc"}')
        false_response = Response(401, '{"error":"invalid"}')
        result = boolean_proof(true_response, false_response, baseline=control)
        assert result.proof.proven
        assert result.proof.evidence["status_diverges"] is True

    def test_both_variants_matching_control_is_not_proven(self):
        control = Response(200, "<p>same</p>")
        result = boolean_proof(control, control, baseline=control)
        assert not result.proof.proven

    def test_failed_response_disqualifies(self):
        result = boolean_proof(Response(0), Response(200, "x"), baseline=Response(200, "x"))
        assert not result.proof.proven
        assert "failed" in result.proof.note


class TestTimeProof:
    @pytest.mark.asyncio
    async def test_reproducible_delay_over_control_is_proven(self):
        calls = {"n": 0}

        async def attack():
            calls["n"] += 1
            import asyncio

            await asyncio.sleep(0.05)

        async def control():
            import asyncio

            await asyncio.sleep(0.0)

        result = await time_proof(attack, control, expected_delay=0.02, repeats=2)
        assert result.proof.proven
        assert calls["n"] == 2

    @pytest.mark.asyncio
    async def test_no_delay_is_not_proven(self):
        async def fast():
            return None

        result = await time_proof(fast, fast, expected_delay=5, repeats=2)
        assert not result.proof.proven


class TestSimilarity:
    def test_identical_pages_are_one(self):
        assert similarity("<p>abc</p>", "<p>abc</p>") == 1.0

    def test_unrelated_pages_are_low(self):
        assert similarity("<p>alpha beta</p>", "<table>gamma delta epsilon</table>") < 0.6

    def test_empty_bodies_are_one(self):
        assert similarity("", "") == 1.0


class TestMarkerEchoGuard:
    """A marker inside an echoed payload proves nothing; a bare marker proves execution."""

    def test_echoed_payload_does_not_count(self):
        payload = "' UNION SELECT 'sentrnl'-- -"
        body = f"<p>{payload}</p>"
        proof = marker_proof(body, ["sentrnl"], baseline=Response(200, "<p>x</p>"), sent_payload=payload)
        assert not proof.proven
        assert proof.evidence.get("echoed_payload") is True

    def test_bare_marker_counts(self):
        payload = "' UNION SELECT 'sentrnl'-- -"
        body = "<table><tr><td>sentrnl</td><td>1</td></tr></table>"
        proof = marker_proof(body, ["sentrnl"], baseline=Response(200, "<table></table>"), sent_payload=payload)
        assert proof.proven
        assert "sentrnl" in proof.evidence["snippet"]

    def test_script_expression_not_treated_as_echo(self):
        """49 never appears in the payload, so the echo guard cannot hide a real hit."""
        assert marker_proof("49", ["49"], baseline=Response(200, "x"), sent_payload="{{7*7}}").proven


class TestJavascriptUriContext:
    """A javascript: URI only fires in a URL-bearing attribute."""

    def test_value_attribute_is_inert(self):
        body = '<input name="first_name" value="javascript:alert(1)">'
        proof = reflection_proof(body, "javascript:alert(1)", context="url")
        assert not proof.proven
        assert "not a URL attribute" in proof.note

    def test_href_attribute_fires(self):
        body = '<a href="javascript:alert(1)">go</a>'
        assert reflection_proof(body, "javascript:alert(1)", context="url").proven

    def test_src_attribute_fires(self):
        body = '<iframe src="javascript:alert(1)"></iframe>'
        assert reflection_proof(body, "javascript:alert(1)", context="url").proven

    def test_plain_text_is_inert(self):
        body = "<p>javascript:alert(1)</p>"
        assert not reflection_proof(body, "javascript:alert(1)", context="url").proven
