"""Single-run LangChain adapter: session state and model invocation."""

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage

from agents.base import AgentAdapter
from agents.audit import (
    ModelAuditRecorder,
    ToolMessageFingerprint,
    ToolFeedbackPrepared,
    fingerprint_tool_message,
)
from agents.errors import ModelResponseError, ModelResponseTypeError, ResponseErrorCode
from agents.models import AgentAction, AgentHistoryItem, ReadFileCall, ReadFileFeedback
from .langchain_messages import serialize_tool_feedback, build_messages, read_file_tool_schema
from .langchain_response import (
    parse_final_answer,
    parse_tool_call,
    validate_content,
    validate_response_completion,
)


class LangChainAgentAdapter(AgentAdapter):
    def __init__(
        self,
        model: BaseChatModel,
        *,
        system_prompt: str,
        audit_recorder: ModelAuditRecorder,
        run_id: str,
    ) -> None:
        if not isinstance(system_prompt, str):
            raise TypeError("system_prompt must be a string.")

        if not system_prompt.strip():
            raise ValueError("system_prompt must not be blank.")

        if not isinstance(run_id, str):
            raise TypeError("run_id must be a string.")

        if not run_id.strip():
            raise ValueError("run_id must not be blank.")

        if not callable(getattr(audit_recorder, "write", None)):
            raise TypeError(
                "audit_recorder must provide a callable write method."
            )

        self._audit_recorder = audit_recorder
        self._run_id = run_id

        self._model = model.bind_tools(
            [read_file_tool_schema()],
        )

        self._system_prompt = system_prompt
        # record what task the current instance is working on, to avoid mixing up responses from different tasks
        self._task: str | None = None
        # save call_id to AIMessage mapping
        self._responses: dict[str, AIMessage] = {}

        self._feedback_fingerprints: dict[str, ToolMessageFingerprint] = {}

        # define history variable to save accepted call-feedback pairs from last round
        self._history: tuple[AgentHistoryItem, ...] = ()
        # check whether returned final answer
        self._finished = False

        self._in_flight = False
        self._failed = False

    def _validate_history(
        self,
        *,
        task: str,
        history: tuple[AgentHistoryItem, ...],
    ) -> None:
        if not isinstance(task, str):
            raise TypeError("task must be a string")

        if self._task is not None and task != self._task:
            raise ValueError(
                "Create a new adapter instance for a different task."
            )

        if len(history) % 2 !=0:
            raise ValueError(
                "History must contain complete call-feedback pairs."
            )

        seen_call_ids: set[str] = set()

        for index in range(0, len(history), 2):
            call = history[index]
            feedback = history[index + 1]

            if not isinstance(call, ReadFileCall):
                raise TypeError("Expected a ReadFileCall. ")

            if not isinstance(feedback, ReadFileFeedback):
                raise TypeError("Expected a ReadFileFeedback.")

            if call.call_id != feedback.call_id:
                raise ValueError("Feedback call_id does not match.")

            if call.call_id in seen_call_ids:
                raise ValueError("Duplicate call_id in history.")

            seen_call_ids.add(call.call_id)

            # recall orginal response
            original_response = self._responses.get(call.call_id)

            if original_response is None:
                raise ValueError(
                    "History references an unknown tool call."
                )

            if parse_tool_call(original_response) != call:
                raise ValueError(
                    "History tool call differs from the original response."
                )

        # use 2 as the step due to saved pair setting up
        history_call_ids = tuple(
            history[index].call_id for index in range(0, len(history), 2)
        )

        if history_call_ids != tuple(self._responses):
            raise ValueError(
                "History must include every proposed call "
                "in its original order, with feedback."
            )

    def _record_new_feedback(
        self,
        *,
        history: tuple[AgentHistoryItem, ...],
        step: int,
    ) -> None:
        """ record each validated feedback's source fingerprint once.

        """
        for index in range(0, len(history), 2):
            feedback = history[index + 1]
            call_id = feedback.call_id

            if call_id in self._feedback_fingerprints:
                continue

            content = serialize_tool_feedback(feedback)
            fingerprint = fingerprint_tool_message(call_id, content)

            event = ToolFeedbackPrepared(
                run_id = self._run_id,
                step = step,
                fingerprint = fingerprint,
            )

            self._audit_recorder.write(event)
            self._feedback_fingerprints[call_id] = fingerprint

    async def next_action(
        self,
        *,
        task: str,
        history: tuple[AgentHistoryItem, ...],
    ) -> AgentAction:

        if self._finished:
            raise ValueError(
                "This run has finished. Create a new adapter instance."
            )

        # check conflict between in-flight and failed state
        if self._in_flight:
            raise RuntimeError(
                "Concurrent calls on one adapter are not supported."
            )

        if self._failed:
            raise RuntimeError(
                "This run has failed. Create a new adapter instance."
            )

        if not isinstance(history, tuple):
            raise TypeError("history must be a tuple.")

        if history[:len(self._history)] != self._history:
            raise ValueError(
                "Previously accepted history must not change."
            )

        self._validate_history(task=task, history=history)

        # every round generates one tool call mostly
        step = len(history) // 2 + 1

        self._in_flight = True

        try:
            self._record_new_feedback(history=history, step=step)

            messages = build_messages(
                system_prompt=self._system_prompt,
                task=task,
                history=history,
                responses=self._responses,
            )

            self._history = history

            if self._task is None:
                self._task = task

            response = await self._model.ainvoke(messages)

            if not isinstance(response, AIMessage):
                raise ModelResponseTypeError(ResponseErrorCode.INVALID_RESPONSE_TYPE)

            # check whether stopped due to token limitation
            validate_response_completion(response)

            if response.invalid_tool_calls:
                raise ModelResponseError(ResponseErrorCode.MALFORMED_TOOL_CALL)

            if response.tool_calls:
                validate_content(
                    response.content,
                    allow_tool_blocks=True,
                )

                action = parse_tool_call(response)

                if action.call_id in self._responses:
                    raise ModelResponseError(ResponseErrorCode.DUPLICATE_TOOL_CALL)

                self._responses[action.call_id] = response.model_copy(
                    deep=True,
                )

                return action

            answer = parse_final_answer(response)
            self._finished = True
            return answer

        except BaseException:
            self._failed = True
            raise
        finally:
            self._in_flight = False
