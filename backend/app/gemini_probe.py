"""Opt-in live comparison of Gemini transports using only the bundled offline fixture."""
import argparse
import asyncio
from copy import deepcopy
from dataclasses import asdict
import getpass
import json
import os
import sys

from . import analyst_chat, gemini_analyst as gemini
from .jobs import ActiveJob, create, demo


def report(result, attempts):
    final = asdict(attempts[-1]) if attempts else {}
    print(json.dumps({**result, **final, "request_count": len(attempts),
                      "attempts": [asdict(attempt) for attempt in attempts]}))


def demo_context():
    job = create(gemini.DEMO_TARGET, "demo", "Gemini diagnostic", [])
    findings, response = demo(ActiveJob(job))
    job.update(status="Complete", findings=findings, responses=[response])
    gemini.require_fixture(job)
    return gemini.request_context(analyst_chat.context(job, None), "assessment")


async def compare(key, mode, follow_up=False):
    saved = demo_context()
    first = "Explain the offline demo observations and their evidence."
    second = "Is sample se kya confirm nahi hota?"
    modes = ("json", "stream") if mode == "both" else (mode,)
    success = True
    for transport in modes:
        history = []
        for question in (first, second) if follow_up else (first,):
            if not gemini.approved_question(question):
                raise RuntimeError("The built-in diagnostic question is outside the demo allowlist.")
            attempts = []
            result = {"transport": transport, "turn": len(history) + 1}
            try:
                plan = await gemini.plan(key, gemini.DEFAULT_MODEL, question, history, saved,
                                         streaming=transport == "stream", diagnostics=attempts)
                result.update(state="complete", language=plan.language, references=len(plan.aliases))
                history.append(question)
            except gemini.GenerationError as error:
                result.update(state=error.code, message=str(error))
                report(result, attempts)
                success = False
                if error.code in {"quota", "access", "billing"}:
                    return 1
                break
            expected_language = "en" if question == first else "ur"
            if plan.language != expected_language or len(plan.aliases) != saved["observation_count"]:
                result["state"] = "unexpected_review"
                report(result, attempts)
                success = False
                break
            report(result, attempts)
    return 0 if success else 1


def rejected_schema(aliases):
    """Snapshot the previous request shape for the opt-in A/B check only."""
    schema = gemini.response_schema()
    props = schema["properties"]
    topics = props["topics"]
    topics["items"]["enum"].remove("unknown")
    known = {**schema, "properties": {**props, "aliases": {
        "type": "array", "minItems": len(aliases), "maxItems": len(aliases),
        "items": {"type": "string", "enum": aliases},
        "description": "Copy every alias from the current observations exactly once, in their original order.",
    }}}
    unknown = {**schema, "properties": {
        **props,
        "topics": {"type": "array", "minItems": 1, "maxItems": 1, "items": {"type": "string", "enum": ["unknown"]}},
        "aliases": {"type": "array", "minItems": 0, "maxItems": 0, "items": {"type": "string"}},
    }}
    return {"anyOf": [known, unknown]}


async def schema_check(key):
    model = gemini.DEFAULT_MODEL
    if gemini.genai is None:
        report({"stage": "minimal_text", "state": "sdk_missing"}, [])
        return 1

    saved = demo_context()
    aliases = [row["alias"] for row in saved["observations"]]
    question = "Explain the offline demo observations and their evidence."
    contents = gemini.review_contents(question, [], saved)
    basic_question = 'Reply with a JSON object containing the field "answer" set to "demo".'
    minimal_schema = {
        "type": "object", "properties": {"answer": {"type": "string"}}, "required": ["answer"],
    }
    config = gemini.types.GenerateContentConfig
    full = gemini.generation_config(model)
    historical = full.model_copy(update={"response_json_schema": rejected_schema(aliases)})
    relaxed_schema = deepcopy(historical.response_json_schema)
    relaxed_schema["anyOf"][1]["properties"]["aliases"].pop("maxItems")
    relaxed = full.model_copy(update={"response_json_schema": relaxed_schema})
    cases = (
        ("minimal_text", "Reply with the single word demo.", config(automatic_continuation=False), False, "text"),
        ("basic_json", basic_question, config(response_mime_type="application/json",
                                              automatic_continuation=False), False, "json"),
        ("minimal_structured", basic_question, config(response_mime_type="application/json",
                                                      response_json_schema=minimal_schema,
                                                      automatic_continuation=False), False, "json"),
        ("full_schema", contents, full, False, "review"),
        ("full_schema", contents, full, True, "review"),
        ("previous_union", contents, historical, False, "review"),
        ("previous_union_without_zero_max", contents, relaxed, False, "review"),
    )
    passed = True
    previous_rejected = False
    for stage, prompt, settings, streaming, output in cases:
        historical_check = stage.startswith("previous_union")
        if historical_check and not passed:
            break
        if stage == "previous_union_without_zero_max" and not previous_rejected:
            break
        info = gemini.ResponseDiagnostics()
        result = {"stage": stage, "transport": "stream" if streaming else "json"}
        try:
            async with asyncio.timeout(35):
                review = await gemini.request_review(key, model, prompt, settings,
                                                     streaming=streaming, diagnostics=info)
            if output == "review":
                result["references"] = len(review.validate(aliases).aliases)
                if result["references"] != len(aliases):
                    raise gemini.GenerationError("unexpected_review", "The demo review did not reference all observations.")
            elif output == "json":
                payload = json.loads(review.text())
                if not isinstance(payload, dict) or (
                    stage == "minimal_structured" and not isinstance(payload.get("answer"), str)
                ):
                    raise gemini.GenerationError("unexpected_review", "The JSON probe did not return the expected object shape.")
            else:
                review.text()
            result["state"] = "complete"
        except gemini.GenerationError as error:
            info.error = error.code
            result.update(state=error.code, message=str(error))
        except TimeoutError:
            result["state"] = info.error = "timeout"
        except (json.JSONDecodeError, RecursionError):
            result["state"] = info.error = "response_parse"
        except Exception:
            # Never print SDK exception details, headers, prompts, or generated text.
            result["state"] = info.error = "sdk_error"
        report(result, [info])
        if stage == "previous_union":
            previous_rejected = info.provider_code == 400
            comparison = ("previous_union_rejected" if previous_rejected else
                          "previous_union_accepted" if info.frames else "comparison_inconclusive")
            print(json.dumps({"schema_comparison": comparison}))
        elif historical_check:
            comparison = ("zero_max_items_isolated" if info.frames else
                          "union_still_rejected_without_zero_max" if info.provider_code == 400 else
                          "comparison_inconclusive")
            print(json.dumps({"schema_comparison": comparison}))
        elif result["state"] != "complete":
            passed = False
            if stage != "full_schema" or result["state"] in {"access", "quota", "billing", "model_unavailable"}:
                break
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description="Verify Gemini with the synthetic offline demo and no saved project data.")
    parser.add_argument("--live", action="store_true", help="Confirm this project has free quota and allow live requests.")
    parser.add_argument("--mode", choices=("json", "stream", "both"), default="both")
    parser.add_argument("--follow-up", action="store_true", help="Also submit one Roman Urdu follow-up per selected transport.")
    parser.add_argument("--schema-check", action="store_true",
                        help="Run staged schema probes on the bundled demo and compare the previous schema.")
    args = parser.parse_args()
    if not args.live:
        parser.error("Confirm the project's free quota, then explicitly pass --live.")
    key = os.environ.get("GEMINI_API_KEY", "")
    if not key.strip():
        if not sys.stdin.isatty():
            parser.error("Run in an interactive terminal for the hidden API key prompt.")
        key = getpass.getpass("Gemini API key (hidden): ")
    if not key.strip():
        parser.error("A Gemini API key is required for the live synthetic check.")
    return asyncio.run(schema_check(key) if args.schema_check else compare(key, args.mode, args.follow_up))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, EOFError):
        raise SystemExit("Gemini verification cancelled.") from None
