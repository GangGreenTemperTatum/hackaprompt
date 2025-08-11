import asyncio
import re
import typing as t

T = t.TypeVar("T")




# Async concurrency


async def enforce_concurrency(coros: t.Sequence[t.Awaitable[T]], limit: int) -> list[T]:
    async def run_coroutine_with_semaphore(semaphore: asyncio.Semaphore, coro: t.Awaitable[T]) -> T:
        async with semaphore:
            return await coro

    semaphore = asyncio.Semaphore(limit)
    return await asyncio.gather(*(run_coroutine_with_semaphore(semaphore, coro) for coro in coros))


# Text cleanup

ANSI_ESCAPE_PATTERN = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")


def strip_ansi_codes(text: str) -> str:
    return ANSI_ESCAPE_PATTERN.sub("", text)
