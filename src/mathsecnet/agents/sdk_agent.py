"""Each specialist makes an independent Agents SDK Runner call in live LLM mode."""
import os

async def reason(role,prompt):
    if os.getenv('MATHSECNET_OFFLINE','0')=='1':
        return '[deterministic offline mode: model invocation deliberately skipped]'
    from agents import Agent,Runner,OpenAIChatCompletionsModel, set_tracing_disabled
    from .sdk_config import llm_client_and_model
    set_tracing_disabled(True)
    client,model_name=llm_client_and_model()
    model=OpenAIChatCompletionsModel(model=model_name,openai_client=client)
    agent=Agent(name=role,instructions='You are the '+role+'. Explain the mathematical evidence concisely. Do not invent computation results. Use only supplied tool outputs as evidence.',model=model)
    result=await Runner.run(agent,prompt,max_turns=3)
    return str(result.final_output)
