import unittest
from dataclasses import replace

from content_policy import evaluate_product
from product_api import ExternalProduct


def product(**overrides):
    base = ExternalProduct(
        external_product_id="v1|1|0",
        title="Insulated Travel Thermos",
        description="Keeps drinks hot on long hauls.",
        price_usd=19.99,
        image_url=None,
    )
    return replace(base, **overrides)


class ContentPolicyTests(unittest.TestCase):
    def test_ordinary_products_are_allowed(self):
        for title in (
            "Wireless Noise-Cancelling Headphones",
            "Heavy-Duty Travel Backpack",
            "Rechargeable LED Flashlight",
        ):
            with self.subTest(title=title):
                self.assertTrue(evaluate_product(product(title=title)).allowed)

    def test_missing_description_is_allowed(self):
        self.assertTrue(evaluate_product(product(description=None)).allowed)

    def test_provider_adult_flag_blocks(self):
        self.assertFalse(evaluate_product(product(adult_only=True)).allowed)

    def test_blocked_category_blocks(self):
        result = evaluate_product(
            product(categories=("Health & Beauty", "Sexual Wellness"))
        )
        self.assertFalse(result.allowed)

    def test_category_match_is_exact_not_substring(self):
        result = evaluate_product(product(categories=("Adult Clothing",)))
        self.assertTrue(result.allowed)

    def test_terms_match_case_punctuation_and_plurals(self):
        cases = [
            product(title="FIREARM cleaning kit"),
            product(title="Firearms storage case"),
            product(description="Great for e-cigarette users"),
            product(description="Fine NUDE art print"),
        ]
        for item in cases:
            with self.subTest(title=item.title, description=item.description):
                self.assertFalse(evaluate_product(item).allowed)

    def test_terms_only_match_whole_words(self):
        self.assertTrue(
            evaluate_product(product(title="Denuded fabric roll")).allowed
        )


if __name__ == "__main__":
    unittest.main()