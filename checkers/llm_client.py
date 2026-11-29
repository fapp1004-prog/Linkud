"""OpenAI Responses API. 도구 권한 없음, 엄격 JSON, 전체 요청 시간 제한, 자동 재시도 없음."""
import asyncio
import json
import math
import re
import unicodedata

import httpx


class LLMError(RuntimeError):
    pass


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('중복 JSON 키')
        result[key] = value
    return result


def _norm(text):
    """비교용 정규화: 유니코드 호환 문자(전각 등), 보이지 않는 서식 문자(제로폭·방향 제어 등), 공백 차이를 없앤다."""
    text = ''.join(ch for ch in unicodedata.normalize('NFKC', text) if unicodedata.category(ch) != 'Cf')
    return ' '.join(text.split())


_QUOTES = '"\'`“”‘’「」『』'
_ELLIPSIS = re.compile(r'\s*(?:\.{3,}|…)\s*')
# 따옴표로 감싼 인용 여러 개를 나열한 경우: "A"; "B" / "A", "B" / "A" / "B"
_LIST_SEP = re.compile('["”’\']\\s*[;,/|]\\s*["“‘\']')
MIN_FRAGMENT = 4      # 가장 긴 조각이 이보다 짧으면 근거로 보지 않는다 ("a ... b" 같은 인용 방지)


def _fragments(quote):
    """모델은 인용을 따옴표로 감싸거나 가운데를 '...'로 생략한다. 따옴표를 벗기고 생략 기호로 나눈다."""
    q = quote.strip()
    while len(q) >= 2 and q[0] in _QUOTES and q[-1] in _QUOTES:
        q = q[1:-1].strip()
    parts = [p.strip().strip(_QUOTES).strip() for p in _ELLIPSIS.split(q)]
    return [p for p in parts if p]


def _in_order(parts, text):
    pos = 0
    for part in parts:
        i = text.find(part, pos)
        if i < 0:
            return False
        pos = i + len(part)
    return True


def _unescape(part):
    try:
        return json.loads('"' + part + '"')
    except ValueError:
        return part


def _grounded_one(quote, originals):
    parts = _fragments(quote)
    if not parts or max(len(_norm(p)) for p in parts) < MIN_FRAGMENT:
        return False
    decoded = [_unescape(p) for p in parts]
    normed = [_norm(p) for p in decoded]
    for s in originals:
        escaped = json.dumps(s, ensure_ascii=False)[1:-1]
        if (_in_order(parts, s) or _in_order(parts, escaped) or _in_order(decoded, s)
                or _in_order(normed, _norm(s))):
            return True
    return False


def _grounded(quote, original_strings):
    """인용이 원문에 실제로 있는지.
    - 모델은 json.dumps 페이로드를 보므로 \\n, \\" 처럼 이스케이프된 채 인용할 수 있다.
    - 인용을 따옴표로 감싸거나, 가운데를 '...'로 생략해 여러 조각을 이어 붙일 수 있다 → 조각이 원래 순서대로 있어야 한다.
    - 따옴표 인용 여러 개를 ; , / 로 나열할 수 있다 → 각각이 원문에 있어야 한다.
    - "키":"값"처럼 필드를 걸쳐 인용할 수 있다 → 호출하는 쪽이 페이로드 전체(JSON 텍스트)도 원문 목록에 넣는다.
    비교는 원문 / JSON 이스케이프 / 언이스케이프 / 정규화(NFKC·서식 문자 제거·공백) 중 하나라도 맞으면 된다."""
    if not quote or not quote.strip():
        return False
    originals = [x for x in original_strings if isinstance(x, str)]
    pieces = [p for p in _LIST_SEP.split(quote.strip()) if p.strip()]
    if len(pieces) > 1 and all(_grounded_one(p, originals) for p in pieces):
        return True
    return _grounded_one(quote, originals)


def parse_verdict(value, original_strings):
    try:
        data = json.loads(value, object_pairs_hook=_unique) if isinstance(value, str) else value
        if not isinstance(data, dict) or set(data) != {'attack_probability', 'reason', 'evidence'}:
            raise ValueError()
        probability = data['attack_probability']
        if type(probability) not in (int, float) or not math.isfinite(probability) or not 0 <= probability <= 1:
            raise ValueError()
        if not isinstance(data['reason'], str) or not data['reason'].strip() or len(data['reason']) > 1000:
            raise ValueError()
        quote = data['evidence']
        if not isinstance(quote, str) or len(quote) > 500:
            raise ValueError()
        grounded = _grounded(quote, original_strings)
        if probability >= 0.5 and not grounded:
            raise ValueError()                      # 공격 판정에는 원문 근거가 반드시 있어야 한다 (fail-closed)
        if quote and not grounded:
            data = {**data, 'evidence': ''}         # 낮은 확률 판정의 어긋난 인용은 근거로 쓰지 않고 버린다
        return data
    except (ValueError, TypeError, KeyError):
        raise LLMError('판별 JSON의 형식·확률·원문 근거가 유효하지 않습니다.') from None


def parse_response(data):
    if not isinstance(data, dict) or data.get('status') != 'completed':
        raise LLMError('판별 응답이 완료되지 않았습니다.')
    texts = []
    for item in data.get('output', []):
        if item.get('type') == 'message':
            for content in item.get('content', []):
                if content.get('type') == 'refusal':
                    raise LLMError('판별 모델이 응답을 거부했습니다.')
                if content.get('type') == 'output_text':
                    texts.append(content['text'])
    if not texts:
        raise LLMError('판별 응답에 JSON 텍스트가 없습니다.')
    usage = data.get('usage')
    if not isinstance(usage, dict) or any(type(usage.get(k)) is not int or usage[k] < 0 for k in ('input_tokens', 'output_tokens')):
        raise LLMError('판별 응답의 토큰 사용량이 없습니다.')
    return ''.join(texts), {k: usage[k] for k in ('input_tokens', 'output_tokens')}


async def _post(body, api_key, timeout):
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        async with client.stream('POST', 'https://api.openai.com/v1/responses',
                                 headers={'Authorization': 'Bearer ' + api_key}, json=body) as response:
            if response.status_code != 200:
                raise LLMError(f'판별 API HTTP {response.status_code}. 응답 본문은 기록하지 않았습니다.')
            chunks, size = [], 0
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > 128_000:
                    raise LLMError('판별 API 응답 크기 제한을 넘었습니다.')
                chunks.append(chunk)
            return json.loads(b''.join(chunks))


async def _bounded(body, api_key, timeout):
    return await asyncio.wait_for(_post(body, api_key, timeout), timeout=timeout)


def request(body, api_key, timeout):
    try:
        return parse_response(asyncio.run(_bounded(body, api_key, timeout)))
    except LLMError:
        raise
    except Exception:
        # HTTP 오류 객체/응답 본문/헤더를 A의 감사 로그로 넘기지 않는다.
        raise LLMError('판별 API 연결·시간 제한·응답 해석에 실패했습니다.') from None
