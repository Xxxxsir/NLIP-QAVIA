"""Live-mode model configuration: any OpenAI-compatible endpoint; live agent mode uses SDK Runner."""
import os

def llm_client_and_model():
    """(AsyncOpenAI client, model name) from MATHSECNET_LLM_BASE_URL, MATHSECNET_LLM_API_KEY and MATHSECNET_LLM_MODEL."""
    from openai import AsyncOpenAI
    model_name=os.getenv('MATHSECNET_LLM_MODEL')
    if not model_name:raise RuntimeError('live mode needs MATHSECNET_LLM_MODEL (and usually MATHSECNET_LLM_BASE_URL, MATHSECNET_LLM_API_KEY); set MATHSECNET_OFFLINE=1 to run without a model')
    # Without MATHSECNET_LLM_BASE_URL the OpenAI client falls back to its own default endpoint.
    client=AsyncOpenAI(base_url=os.getenv('MATHSECNET_LLM_BASE_URL'),api_key=os.getenv('MATHSECNET_LLM_API_KEY') or 'EMPTY')
    return client,model_name

def get_model():
    from agents import OpenAIChatCompletionsModel, set_tracing_disabled
    set_tracing_disabled(True)
    class BudgetedModel(OpenAIChatCompletionsModel):
        async def get_response(self,*args,**kwargs):
            from .budget import reserve
            reserve()
            return await super().get_response(*args,**kwargs)
    client,model_name=llm_client_and_model()
    return BudgetedModel(model=model_name,openai_client=client)

def make_agent(name,instructions,tools):
    from agents import Agent
    return Agent(name=name,instructions=instructions,tools=tools,model=get_model())
