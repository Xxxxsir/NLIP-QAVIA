import asyncio
from .agents.sdk_agent import reason
async def main():
    print(await reason('Connectivity Checker','Reply exactly: LLM_OK'))
if __name__=='__main__':
    asyncio.run(main())
