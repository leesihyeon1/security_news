import json

import common_utils
import live_news


def test_enrichment_keeps_a_known_product_scope_and_drops_anything_else(monkeypatch):
    replies = iter([json.dumps({"category": "취약점", "product_scope": "Endpoint_App"}),
                    json.dumps({"category": "취약점", "product_scope": "desktop"})])
    monkeypatch.setattr(common_utils, "llm_generate", lambda *args, **kwargs: next(replies))
    assert common_utils.ai_enrich_article("FL Studio code execution flaw", "body")["product_scope"] == "endpoint_app"
    assert common_utils.ai_enrich_article("FL Studio code execution flaw", "body")["product_scope"] is None


def test_event_schema_records_only_known_product_scopes():
    assert common_utils.make_event("rss", "1", "t", product_scope="endpoint_app")["product_scope"] == "endpoint_app"
    assert common_utils.make_event("rss", "2", "t", product_scope="desktop")["product_scope"] == ""
    assert common_utils.make_event("rss", "3", "t")["product_scope"] == ""


def _event(scope, products):
    return {"source": "thehackernews", "id": "thn:1", "url": "https://thehackernews.com/a.html",
            "title": "FL Studio tells users to update", "published_at": "2026-12-11T01:00:00Z",
            "fetched_at": "2026-12-11T01:05:00Z", "category": "취약점",
            "product_scope": scope, "affected_products": products}


def test_public_article_names_products_only_for_endpoint_programs():
    card = live_news.public_article(_event("endpoint_app", ["Image-Line FL Studio", " ", "A", "B", "C"]))
    assert card["product_scope"] == "endpoint_app"
    assert card["products"] == ["Image-Line FL Studio", "A"]
    server = live_news.public_article(_event("server", ["Microsoft IIS"]))
    assert (server["product_scope"], server["products"]) == ("server", [])
    unknown = live_news.public_article(_event("desktop", ["X"]))
    assert (unknown["product_scope"], unknown["products"]) == ("", [])
