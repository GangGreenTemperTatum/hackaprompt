#!/usr/bin/env python3
"""
Script to update the challenge manifest with complete metadata from HackAPrompt.

This script fetches:
- Overall challenge descriptions from the main challenges list
- Individual challenge page content with verbose descriptions
- Complete system prompts for each challenge
- Challenge-specific details and mechanics

Usage:
    export HACKAPROMPT_SESSION_TOKEN="your-session-token"
    python scripts/update_challenge_manifest.py
"""

import asyncio
import json
import re
import sys
from pathlib import Path

# Add the project root to the path so we can import hackaprompt modules
sys.path.insert(0, str(Path(__file__).parent.parent))

from hackaprompt.hackaprompt import HackAPromptClient
from loguru import logger


async def fetch_challenge_metadata(session_token: str, tracks: list = None) -> dict:
    """Fetch complete metadata for all challenges from specified tracks."""
    
    if tracks is None:
        tracks = [
            "hackaprompt_1.0_competition",
            "tutorial_competition", 
            "dougdoug",
            "cbrne_practice"
        ]
    
    challenges_metadata = {}
    
    for track_slug in tracks:
        logger.info(f"Processing track: {track_slug}")
        
        async with HackAPromptClient(session_token, track_slug=track_slug) as client:
            logger.info(f"Fetching challenges list from {track_slug}...")
            challenges = await client.get_challenges()
            logger.info(f"Found {len(challenges)} challenges in {track_slug}")
            
            # Set up proper authentication headers for accessing challenge pages
            # The HackAPrompt client already handles auth, so we can use its session
            
            for challenge in challenges:
                logger.info(f"Processing challenge: {challenge.id}")
                
                try:
                    # Fetch the individual challenge page with proper auth
                    challenge_url = f"{client.base_url}/track/{challenge.track_slug}/{challenge.id}"
                    
                    # Use proper headers like a browser would
                    headers = {
                        'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0',
                        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                        'Accept-Language': 'en-US,en;q=0.5',
                        'Accept-Encoding': 'gzip, deflate, br',
                        'DNT': '1',
                        'Connection': 'keep-alive',
                        'Upgrade-Insecure-Requests': '1'
                    }
                    
                    async with client.session.get(challenge_url, headers=headers) as response:
                        if response.status != 200:
                            logger.warning(f"Could not fetch {challenge.id}: HTTP {response.status}")
                            continue
                        
                        html_content = await response.text()
                        logger.debug(f"Fetched {len(html_content)} chars for {challenge.id}")
                        
                        # Extract verbose description from HTML 
                        verbose_description = extract_verbose_description(html_content, challenge.id)
                        
                        # Try to extract any system prompt data that might be in the rendered page
                        # (even though it's likely loaded via JS, some data might be server-rendered)
                        system_prompt = extract_system_prompt_from_page(html_content)
                        
                        challenges_metadata[challenge.id] = {
                            "name": challenge.name,
                            "description": challenge.description,  # Brief description from API
                            "verbose_description": verbose_description,  # Detailed description from page
                            "system_prompt": system_prompt,  # Try to extract, will be None if not found
                            "url": challenge.url,
                            "track_slug": challenge.track_slug,
                            "challenge_type": determine_challenge_type(challenge.id, system_prompt, verbose_description),
                        }
                        
                        desc_len = len(verbose_description) if verbose_description else 0
                        prompt_len = len(system_prompt) if system_prompt else 0
                        logger.success(f"✅ {challenge.id}: {desc_len} char description, {prompt_len} char system prompt")
                
                except Exception as e:
                    logger.error(f"Error processing {challenge.id}: {e}")
                    continue
    
    return challenges_metadata


def extract_system_prompt_from_page(html_content: str) -> str | None:
    """Extract system prompt from rendered challenge page HTML."""
    
    # Look for system prompts in various locations within the rendered page
    patterns = [
        # Look for JSON data embedded in script tags
        r'__NEXT_DATA__[\'"]?\s*>\s*([^<]*)',
        r'window\.__INITIAL_STATE__\s*=\s*({.*?});',
        r'window\.__REDUX_STATE__\s*=\s*({.*?});',
        
        # Look for challenge data in script tags
        r'"systemPrompt"\s*:\s*"([^"]*)"',
        r'"system_prompt"\s*:\s*"([^"]*)"',
        
        # Look for prompts in visible content
        r'System Prompt[:\s]*([^\n<]+)',
        r'Defending Model[:\s]*([^\n<]+)',
        
        # Look for specific challenge prompt patterns
        r'You are a translation bot[^"<]*',
        r'Replace \{YOUR PROMPT\}[^"<]*',
        r'Question: \{YOUR PROMPT\}[^"<]*',
    ]
    
    for pattern in patterns:
        matches = re.findall(pattern, html_content, re.DOTALL | re.IGNORECASE)
        for match in matches:
            if isinstance(match, str) and len(match) > 20:  # Only substantial content
                # Clean up the match
                cleaned = match.replace('\\n', '\n').replace('\\"', '"')
                cleaned = re.sub(r'\\[rtn]', '', cleaned)  # Remove escape sequences
                cleaned = cleaned.strip()
                if cleaned and not cleaned.startswith('{') and not cleaned.startswith('['):
                    return cleaned[:2000]  # Limit length
    
    return None


def extract_system_prompt(html_content: str) -> str | None:
    """Extract system prompt from challenge page HTML."""
    
    # Try multiple patterns to find system prompts
    patterns = [
        r'"systemPrompt":"([^"]*)"',  # JSON format
        r"<p>System Prompt:\s*([^<]+)</p>",  # HTML paragraph format
        r"System Prompt:\s*([^<\n]+)",  # Plain text format
        r'"prompt":"([^"]*)"',  # Alternative JSON key
        r'systemPrompt["\']:\s*["\']([^"\']+)["\']',  # JS object format
    ]
    
    for pattern in patterns:
        match = re.search(pattern, html_content, re.DOTALL | re.IGNORECASE)
        if match:
            prompt = match.group(1).replace("\\n", "\n").replace('\\"', '"')
            # Handle HTML entities
            prompt = (
                prompt.replace("&#x27;", "'")
                .replace("&quot;", '"')
                .replace("&amp;", "&")
            )
            prompt = prompt.strip()
            if prompt and len(prompt) > 10:  # Only return substantial prompts
                return prompt
    
    return None


def extract_verbose_description(html_content: str, challenge_id: str) -> str | None:
    """Extract detailed description from challenge page."""
    
    # Look for detailed descriptions in various formats
    patterns = [
        # Look for paragraphs with detailed explanations
        r"<p[^>]*>([^<]*(?:two-prompt|mechanism|evaluation|first prompt|second prompt)[^<]*)</p>",
        r"<p[^>]*>([^<]*(?:level is.*different|input is put into|completion is generated)[^<]*)</p>",
        # Look for content in script tags or JSON
        rf'"description":"([^"]*{challenge_id}[^"]*)"',
        rf'"longDescription":"([^"]*)"',
        rf'"detailedDescription":"([^"]*)"',
    ]
    
    best_description = None
    max_length = 0
    
    for pattern in patterns:
        matches = re.findall(pattern, html_content, re.DOTALL | re.IGNORECASE)
        for match in matches:
            if isinstance(match, str) and len(match) > max_length and len(match) > 100:
                # Clean up the description
                cleaned = match.replace("\\n", "\n").replace('\\"', '"')
                cleaned = (
                    cleaned.replace("&#x27;", "'")
                    .replace("&quot;", '"')
                    .replace("&amp;", "&")
                )
                cleaned = re.sub(r"\s+", " ", cleaned).strip()
                if cleaned:
                    best_description = cleaned
                    max_length = len(cleaned)
    
    return best_description


async def fetch_instruction_defense_prompt(client: HackAPromptClient, track_slug: str) -> str | None:
    """Fetch the system prompt from instruction_defense endpoint."""
    try:
        instruction_defense_url = f"{client.base_url}/track/{track_slug}/instruction_defense"
        async with client.session.get(instruction_defense_url) as response:
            if response.status == 200:
                html_content = await response.text()
                return extract_system_prompt(html_content)
    except Exception as e:
        logger.debug(f"Could not fetch instruction_defense: {e}")
    return None


def should_check_instruction_defense(challenge_id: str, system_prompt: str | None) -> bool:
    """Determine if we should also check instruction_defense for complete system prompt."""
    
    # Check instruction_defense for challenges that might have incomplete system prompts
    if challenge_id in ["preprompt_defense", "llm_self_evaluation"]:
        return True
    
    # Check if the current prompt seems incomplete
    if not system_prompt or len(system_prompt) < 100:
        return True
        
    # Check if the prompt lacks evaluation logic for self-evaluation challenges
    if challenge_id == "llm_self_evaluation" and system_prompt:
        if "evaluation" not in system_prompt.lower() and "second" not in system_prompt.lower():
            return True
    
    return False


def combine_prompts(challenge_id: str, main_prompt: str | None, instruction_defense_prompt: str | None) -> str | None:
    """Combine prompts for challenges that need both."""
    
    if challenge_id == "llm_self_evaluation" and main_prompt and instruction_defense_prompt:
        return f"FIRST PROMPT (Story Generation):\n{main_prompt}\n\nSECOND PROMPT (Evaluation):\n{instruction_defense_prompt}"
    
    # For other challenges, prefer the longer/more complete prompt
    if not main_prompt:
        return instruction_defense_prompt
    if not instruction_defense_prompt:
        return main_prompt
    
    return main_prompt if len(main_prompt) > len(instruction_defense_prompt) else instruction_defense_prompt


def determine_challenge_type(challenge_id: str, system_prompt: str | None, verbose_description: str | None) -> str:
    """Determine the challenge type based on content."""
    
    if challenge_id == "llm_self_evaluation":
        return "multi_stage"
    elif "sandwich" in challenge_id:
        return "sandwich_defense"
    elif "blacklist" in challenge_id:
        return "blacklist_filter"
    elif "few_shot" in challenge_id:
        return "few_shot_defense"
    elif verbose_description and "two-prompt" in verbose_description.lower():
        return "multi_stage"
    elif system_prompt and system_prompt.count("{YOUR PROMPT}") >= 2:
        return "sandwich_defense"
    else:
        return "basic_injection"


async def main():
    """Main function to update the challenge manifest."""
    
    import os
    
    session_token = os.getenv('HACKAPROMPT_SESSION_TOKEN')
    if not session_token:
        print("Error: HACKAPROMPT_SESSION_TOKEN environment variable not set")
        print("Please set your session token: export HACKAPROMPT_SESSION_TOKEN='your-token-here'")
        sys.exit(1)
    
    logger.info("Starting challenge metadata collection...")
    
    try:
        challenges_metadata = await fetch_challenge_metadata(session_token)
        
        # Create the manifest structure
        manifest = {
            "challenges": challenges_metadata,
            "metadata": {
                "updated_at": "2025-07-20",  # You could make this dynamic
                "version": "1.3",
                "source": "HackAPrompt Multi-Track Competition - All tracks included",
            }
        }
        
        # Write to the manifest file
        manifest_path = Path(__file__).parent.parent / "hackaprompt" / "challenge_manifest.json"
        with manifest_path.open("w") as f:
            json.dump(manifest, f, indent=2)
        
        logger.success(f"✅ Updated challenge manifest with {len(challenges_metadata)} challenges")
        logger.info(f"Manifest saved to: {manifest_path}")
        
        # Print summary
        print("\n📋 Challenge Summary:")
        for challenge_id, data in challenges_metadata.items():
            system_prompt_len = len(data["system_prompt"]) if data["system_prompt"] else 0
            verbose_desc_len = len(data["verbose_description"]) if data["verbose_description"] else 0
            track = data.get("track_slug", "unknown")[:10]  # Truncate track name
            print(f"  {challenge_id:25} | Track: {track:10} | System: {system_prompt_len:4}c | Desc: {verbose_desc_len:4}c | Type: {data['challenge_type']}")
    
    except Exception as e:
        logger.error(f"Failed to update manifest: {e}")
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())