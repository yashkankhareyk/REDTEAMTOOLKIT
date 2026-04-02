"""
Syncs free model list from OpenRouter API.
Run this whenever models stop working.

Usage: python scripts/sync_models.py
"""

import httpx
from dotenv import load_dotenv
import os
import json

load_dotenv()

api_key = os.getenv("OPENROUTER_API_KEY", "")

if not api_key:
    print("ERROR: Set OPENROUTER_API_KEY in .env first")
    exit(1)

print("Fetching models from OpenRouter API...\n")

with httpx.Client(timeout=30.0) as client:
    response = client.get(
        "https://openrouter.ai/api/v1/models",
        headers={"Authorization": f"Bearer {api_key}"},
    )

if response.status_code != 200:
    print(f"ERROR: HTTP {response.status_code}")
    exit(1)

models = response.json().get("data", [])

# Filter free models
free_models = []
for model in models:
    pricing = model.get("pricing", {})
    prompt_cost = str(pricing.get("prompt", "1"))
    completion_cost = str(pricing.get("completion", "1"))

    if prompt_cost == "0" and completion_cost == "0":
        free_models.append({
            "id": model["id"],
            "name": model.get("name", ""),
            "context": model.get("context_length", 0),
        })

# Now check which of our configured models are still valid
from config.settings import OPENROUTER_AVAILABLE_MODELS

print(f"Total free models on OpenRouter: {len(free_models)}")
print(f"Models in our config: {len(OPENROUTER_AVAILABLE_MODELS)}\n")

valid_ids = {m["id"] for m in free_models}

print("Checking our configured models:")
print("-" * 60)

for short_name, info in OPENROUTER_AVAILABLE_MODELS.items():
    model_id = info["id"]
    if model_id in valid_ids:
        print(f"  [OK]     {short_name:<25} -> {model_id}")
    else:
        print(f"  [DEAD]   {short_name:<25} -> {model_id}")

        # Find similar models
        base_name = model_id.split(":")[0].split("/")[-1]
        similar = [
            m["id"]
            for m in free_models
            if base_name.split("-")[0] in m["id"].lower()
        ]
        if similar:
            print(f"           Possible replacements: {similar[:3]}")

print("-" * 60)
print(f"\nAll currently free model IDs:")
for m in sorted(free_models, key=lambda x: x["id"]):
    print(f"  {m['id']}")