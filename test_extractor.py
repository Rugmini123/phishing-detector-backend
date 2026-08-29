from feature_extractor import extract_features

test_url = "https://www.google.com"
result = extract_features(test_url)

print(f"URL tested: {test_url}\n")
for key, value in result.items():
    print(f"{key}: {value}")

print(f"\nTotal features extracted: {len(result)}")