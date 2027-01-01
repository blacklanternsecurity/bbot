from bbot.modules.wayback import _parse_cdx_response


def test_parse_cdx_response_uses_stdlib_json():
    payload = '[["original"], ["http://a.example"], ["http://b.example"]]'
    assert _parse_cdx_response(payload) == ["http://a.example", "http://b.example"]
    assert _parse_cdx_response('[["original"], []]') == []
    assert _parse_cdx_response('{"not": "a list"}') is None


def test_parse_cdx_response_accepts_bytes():
    payload = b'[["original"], ["http://a.example"]]'
    assert _parse_cdx_response(payload) == ["http://a.example"]
