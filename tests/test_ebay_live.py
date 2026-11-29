import os
import unittest

from dotenv import load_dotenv

from product_api import EbayApiError, EbayProductApiClient

load_dotenv()


def make_client():
    client_id = os.environ.get("EBAY_CLIENT_ID", "").strip()
    client_secret = os.environ.get("EBAY_CLIENT_SECRET", "").strip()
    sandbox = os.getenv("EBAY_SANDBOX", "true").strip().lower() == "true"
    return client_id, client_secret, EbayProductApiClient(
        client_id, client_secret, sandbox=sandbox
    )


def describe_failure(client, exc):
    cause = exc.__cause__
    body = ""
    if hasattr(cause, "read"):
        body = cause.read().decode("utf-8", "replace")[:300]
    return (
        f"eBay rejected the request ({client.base_url}): "
        f"{type(cause).__name__}, HTTP {getattr(cause, 'code', None)}, "
        f"URL {getattr(cause, 'url', None)}, body {body}"
    )


@unittest.skipUnless(
    os.getenv("RUN_LIVE_EBAY_TESTS") == "1",
    "Set RUN_LIVE_EBAY_TESTS=1 to call the real eBay API.",
)
class LiveEbayConnectionTests(unittest.TestCase):
    def setUp(self):
        client_id, client_secret, self.client = make_client()
        self.assertTrue(client_id, "EBAY_CLIENT_ID is not set")
        self.assertTrue(client_secret, "EBAY_CLIENT_SECRET is not set")

    def test_configured_credentials_can_search(self):
        try:
            products = self.client.search("thermos")
        except EbayApiError as exc:
            self.fail(describe_failure(self.client, exc))

        self.assertIsInstance(products, list)

    def test_lookup_by_id_returns_the_same_item_id_as_search(self):
        try:
            products = self.client.search("thermos")
            if not products:
                self.skipTest("Search returned no listings to look up.")
            found = self.client.get_by_external_id(
                products[0].external_product_id
            )
        except EbayApiError as exc:
            self.fail(describe_failure(self.client, exc))

        self.assertIsNotNone(found)
        self.assertEqual(
            found.external_product_id, products[0].external_product_id
        )

    def test_results_carry_category_data_for_the_content_policy(self):
        try:
            products = self.client.search("thermos")
            if not products:
                self.skipTest("Search returned no listings.")
            found = self.client.get_by_external_id(
                products[0].external_product_id
            )
        except EbayApiError as exc:
            self.fail(describe_failure(self.client, exc))

        self.assertTrue(
            any(item.categories for item in products),
            "search results contained no category data",
        )
        self.assertTrue(
            found is not None and found.categories,
            "item lookup returned no category data",
        )

if __name__ == "__main__":
    unittest.main()