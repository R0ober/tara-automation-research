"""Test doubles shared by several test files."""

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel


class ScriptedModel(GenericFakeChatModel):
    """A fake chat model that replies with a fixed list of messages, in order.

    Pass ``messages=iter([...])``. Each model call returns the next message.
    Tools are accepted and ignored, because the script already decides which
    tool calls the "model" makes.
    """

    def bind_tools(self, tools, **kwargs):
        return self
