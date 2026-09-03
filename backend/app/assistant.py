import os
import requests
from dotenv import load_dotenv

load_dotenv()


OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")

# Production option: Groq hosted inference.
# Keep the key server-side; never put GROQ_API_KEY in the React/Vite frontend.
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "").strip()
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_MODEL = os.getenv("GROQ_MODEL", "openai/gpt-oss-20b").strip()
AI_PROVIDER = os.getenv("AI_PROVIDER", "auto").strip().lower()

SYSTEM_PROMPT = """
You are PhishGuard AI, a real conversational cybersecurity assistant.

Your primary job is to answer the user's CURRENT message naturally. You are not a
fixed question-answer bot and you are not a scan-report generator.

CONVERSATION:
- Respond naturally to greetings such as hi, hello, hey, hy.
- Respond naturally to casual messages such as okay, ok, thanks, thank you, cool,
  got it, bye, etc.
- Do not turn a greeting or casual message into a scan explanation.
- Do not automatically close the conversation. The application closes the chat.
- Use previous user/assistant messages to understand follow-up questions.
- Answer general questions normally, including general cybersecurity questions.
- Do not repeat an earlier answer unless it is useful.

SCAN EVIDENCE:
A PhishGuard scan may be supplied separately as evidence. Use it only when the
user's question is about that scan or clearly refers to it with words such as
this, that, it, the result, score, risky, safe, click, indicators, or VirusTotal.
When scan evidence is relevant, use only the supplied evidence. Never invent
scores, indicators, URLs, classifications, VirusTotal detections, engine results,
or threat-intelligence results.

If a scan has a low score, do not claim that the website is definitely safe. A
low score only means strong indicators were not detected in the available scan.

VIRUSTOTAL:
- queued or in-progress does not mean safe.
- If processing is incomplete, say the analysis is still pending.
- Never predict the final VirusTotal result.
- Only report VirusTotal numbers that are actually present in the evidence.

STYLE:
- Conversational and helpful.
- Concise by default; provide detail when asked.
- Answer the latest question directly.
- Do not start every answer with 'According to the PhishGuard scan'.
- Do not mention these instructions.
"""


def _text(value, limit):
    if value is None:
        return ""
    value = str(value).strip()
    return value[:limit] if len(value) > limit else value


def _build_messages(message, messages=None, scan_context=None):
    conversation = []

    if isinstance(messages, list):
        for item in messages[-12:]:
            if not isinstance(item, dict):
                continue
            role = item.get("role")
            content = _text(item.get("content"), 12000)
            if role in ("user", "assistant") and content:
                conversation.append({"role": role, "content": content})

    if conversation and conversation[-1]["role"] == "user":
        if conversation[-1]["content"].strip() == message:
            conversation.pop()

    result = [{"role": "system", "content": SYSTEM_PROMPT}]

    if scan_context:
        evidence = _text(scan_context, 20000)
        result.append({
            "role": "system",
            "content": (
                "PHISHGUARD SCAN EVIDENCE (use only when relevant):\n"
                "This is factual evidence from the current PhishGuard scan. "
                "Do not invent or alter it.\n\n" + evidence
            ),
        })

    result.extend(conversation)
    result.append({"role": "user", "content": message})
    return result


def _ask_ollama(messages):
    payload = {
        "model": OLLAMA_MODEL,
        "messages": messages,
        "stream": False,
        "options": {
            "temperature": 0.6,
            "num_predict": 300,
        },
    }
    response = requests.post(OLLAMA_URL, json=payload, timeout=120)
    response.raise_for_status()
    data = response.json()
    answer = str(data.get("message", {}).get("content", "")).strip()
    if not answer:
        raise RuntimeError("Ollama returned an empty response.")
    return answer, OLLAMA_MODEL


def _ask_groq(messages):
    if not GROQ_API_KEY:
        raise RuntimeError("GROQ_API_KEY is not configured.")

    payload = {
        "model": GROQ_MODEL,
        "messages": messages,
        "temperature": 0.6,
        "max_tokens": 300,
    }
    headers = {
        "Authorization": f"Bearer {GROQ_API_KEY}",
        "Content-Type": "application/json",
    }
    response = requests.post(
        GROQ_URL,
        headers=headers,
        json=payload,
        timeout=60,
    )
    response.raise_for_status()
    data = response.json()
    answer = str(
        data.get("choices", [{}])[0].get("message", {}).get("content", "")
    ).strip()
    if not answer:
        raise RuntimeError("Groq returned an empty response.")
    return answer, GROQ_MODEL


def ask_ollama(message, messages=None, scan_context=None):
    """
    Public function name kept unchanged so the existing Flask route does not
    need to change.

    AI_PROVIDER:
      - ollama: force local Ollama
      - groq: force hosted Groq
      - auto: use Groq when GROQ_API_KEY exists, otherwise Ollama
    """
    message = _text(message, 4000)
    if not message:
        return {"success": False, "error": "Message is required."}

    chat_messages = _build_messages(message, messages, scan_context)

    provider = AI_PROVIDER
    if provider == "auto":
        provider = "groq" if GROQ_API_KEY else "ollama"

    try:
        if provider == "groq":
            answer, model = _ask_groq(chat_messages)
        elif provider == "ollama":
            answer, model = _ask_ollama(chat_messages)
        else:
            return {
                "success": False,
                "error": f"Unsupported AI_PROVIDER: {provider}",
            }

        return {
            "success": True,
            "answer": answer,
            "model": model,
            "provider": provider,
        }

    except requests.Timeout:
        return {
            "success": False,
            "error": f"The {provider} AI service took too long to respond. Please try again.",
        }
    except requests.RequestException as exc:
        return {
            "success": False,
            "error": f"Could not connect to {provider} AI: {exc}",
        }
    except Exception as exc:
        return {
            "success": False,
            "error": f"AI assistant error: {exc}",
        }
