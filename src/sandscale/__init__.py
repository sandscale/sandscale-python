# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Sandscale Python SDK.

Every call goes to Sandscale's public API (https://api.sandscale.dev by default) as the API
key's or the signed-in person's own identity; the server decides what is allowed, the SDK only
carries the answer::

    from sandscale import Sandscale

    with Sandscale(region="eu") as sandscale:
        box = sandscale.sandboxes.create(template="builtin:python")
        run = sandscale.sandboxes.run(box.id, "python -V", region=box.region, on_stdout=print)
        sandscale.sandboxes.stop(box.id, region=box.region)
"""

from __future__ import annotations
from ._async import AsyncCommandHandle, AsyncSandboxes, AsyncSandboxHandle, AsyncSandscale
from ._handle import CommandHandle, SandboxCommands, SandboxFiles, SandboxHandle, SandboxSessions
from ._ops import CommandInfo, FileInfo, FileListing, ForkPage, ListEntry, MetricSample, SandboxLifetime, SandboxMetrics, WriteEntry

from typing import Any, Mapping, Optional

import httpx

from ._account import Account
from ._agent_permissions import AgentPermissions
from ._network import Network, NetworkDefaults, NetworkSettings
from ._api import Api, ApiArgumentError, ApiFunction, ApiNamespace
from ._code import (
    ApiErrorInfo,
    CodePolicy,
    CodePolicyService,
    ConsoleLine,
    PendingApproval,
    SearchResult,
    Task,
    TaskError,
    TaskFailedError,
    Tasks,
    TaskTimeoutError,
    execute as _execute,
    search as _search,
)
from ._call import call as _call, operations
from ._capabilities import Capabilities, capabilities as _capabilities
from ._builtin import BUILTIN_TEMPLATES
from ._blobs import Blobs, InvoiceDownload, StreamEvent
from ._admin import Policy, Snapshots, Templates, Traces, Webhooks, verify_webhook_signature
from ._egress import EffectiveEgress, Egress, EgressPolicy, EgressPush, EgressRule, ProjectEgressPolicy
from ._compute import AgentCloud, LabHosts
from ._objects import Objects
from ._parallel import BoxRun, CreateManyResult, Parallel, QueuedStart, RunsResult, Shard, ShardResult
from ._workspace_runs import WorkspaceExecResult, WorkspaceRun, WorkspaceRunOutput, WorkspaceRunStart
from ._privnet import (
    PrivateNetwork,
    PrivateNetworkList,
    PrivateNetworkMember,
    PrivateNetworkMembership,
    PrivateNetworkPolicy,
    PrivateNetworks,
    PrivateService,
    PrivateServiceRef,
    PrivateServices,
)
from ._services import BuildHosts, Caches, ProcessInfo, ProcessLogs, ProcessStart, Sandboxes, Volumes, Workspaces, Workstations
from ._upload import UploadFolderResult, UploadLink, UploadLinkResult
from ._transport import DEFAULT_BASE_URL, SANDSCALE_REGION_URLS, TokenSource, Transport
from ._version import VERSION
from .errors import (
    AccountExistsError,
    APIConnectionError,
    ApprovalPendingError,
    AuthenticationError,
    ConfigurationError,
    ConflictError,
    EntitlementError,
    FairUseLimit,
    LimitInfo,
    PlanRefusal,
    FreeAlreadyClaimedError,
    FreeDailyLimitError,
    FreeMonthlyLimitError,
    FreeNewAccountLimitError,
    InvalidRequestError,
    KillSwitchError,
    LimitExceededError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    RegionError,
    SandscaleError,
    SandboxWakingError,
    ImageUpdatingError,
    ServerError,
    ServiceUnavailableError,
)
from .admin_models import (
    CodeModeUsage,
    DailyUsage,
    GithubLinkStart,
    Identity,
    PeriodUsage,
    RampUsage,
    UsageLimits,
    TraceCost,
    NoncurrentVersionExpiration,
    BucketUsage,
    BucketEndpoints,
    ApiKeyLimits,
    AppShareResult,
    AccessKey,
    AgentTask,
    ApiKey,
    ApiKeyList,
    BackupVerification,
    Billing,
    Bucket,
    BucketList,
    CacheEntry,
    CacheView,
    Checkout,
    CreatedAccessKey,
    CreatedApiKey,
    CreatedWebhook,
    CreditBalance,
    DefaultRetention,
    LabHost,
    LeaseArtifact,
    LeaseRun,
    LifecycleRule,
    ObjectsLimits,
    OpenLink,
    PlanOffer,
    PlanState,
    PortExposure,
    PreviewLink,
    PublicPreviewStatus,
    RegionInfo,
    SandboxPolicy,
    SandboxSshCertificate,
    SandboxSshInfo,
    SnapshotList,
    SnapshotUsage,
    Template,
    TemplateBuild,
    TemplateBuildStatus,
    Trace,
    TraceBox,
    TraceCommand,
    TraceEvent,
    TraceExport,
    TraceExportTest,
    TraceFile,
    TraceSpan,
    TraceSummary,
    Usage,
    Webhook,
    WebhookDelivery,
    WorkspaceApp,
    WorkspaceBackup,
)
from ._lifecycle import END_RESTORE_FAILED, SANDBOX_RESTORING
from .models import (
    SandboxRestore,
    DependencyCache,
    CacheResult,
    ActivityDay,
    ComputeActivity,
    ComputeActivityDay,
    ComputeActivityGroup,
    ComputeKind,
    ConnectInfo,
    FileEntry,
    Fork,
    ForkChild,
    ForkNotice,
    Lease,
    LeaseConnectInfo,
    ListResult,
    OutputChunk,
    Pool,
    RegionPage,
    RepoCacheResult,
    RepoCheckout,
    BatchStart,
    SnapshotBatch,
    RunEnd,
    BatchCommandResult,
    BatchResult,
    Notice,
    RunOutput,
    RunResult,
    Sandbox,
    SandboxActivity,
    Snapshot,
    SSHCertificate,
    VaultEnvRef,
    Volume,
    VolumeAttachment,
    Workspace,
    WorkspaceBuild,
)


class Sandscale:
    """The Sandscale client.

    :param api_key: a Sandscale API key (default ``$SANDSCALE_API_KEY``); give this or ``token``.
    :param token: the person's own sign-in access token, or a function returning a current one.
    :param base_url: default ``$SANDSCALE_BASE_URL``, else ``https://api.sandscale.dev``.
    :param org_id: sent as ``X-Org-ID`` and used by the workspace and build host routes
        (default ``$SANDSCALE_ORG_ID``).
    :param region: region of every call that names none (``"us"`` or ``"eu"``).
    :param region_urls: explicit API URL per region instead of the server's region list.
    :param timeout: per-request timeout in seconds.
    :param max_retries: retries of safe (GET) calls after a connection error, 429, 502, 503, 504.
    """

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        token: Optional[TokenSource] = None,
        base_url: Optional[str] = None,
        org_id: Optional[str] = None,
        region: Optional[str] = None,
        region_urls: Optional[Mapping[str, str]] = None,
        timeout: float = 60.0,
        max_retries: int = 2,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.transport = Transport(
            api_key=api_key,
            token=token,
            base_url=base_url,
            org_id=org_id,
            region=region,
            region_urls=region_urls,
            timeout=timeout,
            max_retries=max_retries,
            http_client=http_client,
        )
        self.sandboxes = Sandboxes(self.transport)
        #: Many boxes in one call, one command on many boxes, one wait for many runs, test shards.
        self.parallel = Parallel(self.transport, self.sandboxes)
        #: Persistent volumes; attach them with ``sandboxes.attach_volume``.
        self.volumes = Volumes(self.transport)
        #: Dependency caches; restore and save them with ``sandboxes.restore_cache`` and ``save_cache``.
        self.caches = Caches(self.transport)
        self.workspaces = Workspaces(self.transport)
        #: Workstations: Remote Desktop into one (``remote_desktop``).
        self.workstations = Workstations(self.transport)
        self.build_hosts = BuildHosts(self.transport, self.workspaces)
        #: The Network service: what boxes may reach and why.
        self.network = Network(self.transport)
        self.snapshots = Snapshots(self.transport)
        self.templates = Templates(self.transport)
        self.policy = Policy(self.transport)
        #: The organization's and its projects' egress policy (Enterprise).
        self.egress = Egress(self.transport)
        self.webhooks = Webhooks(self.transport)
        self.traces = Traces(self.transport)
        #: Private networks between sandboxes: the ones you see, kill and lift, and the setting.
        self.private_networks = PrivateNetworks(self.transport)
        self.objects = Objects(self.transport)
        self.lab_hosts = LabHosts(self.transport)
        self.agent_cloud = AgentCloud(self.transport)
        self.account = Account(self.transport)
        #: Downloads, event streams and uploads of bytes: audit exports, invoices, logs, build artifacts.
        self.blobs = Blobs(self.transport)
        #: AI agent connections, what each may do, and their requests waiting for the person.
        self.agent_permissions = AgentPermissions(self.transport)
        #: Code mode tasks (``execute`` starts one).
        self.tasks = Tasks(self.transport)
        #: What a code mode script must ask a person about first.
        self.code_policy = CodePolicyService(self.transport)
        self._api: Optional[Api] = None

    @property
    def api(self) -> Api:
        """The typed Sandscale API, ``api.<namespace>.<function>(**args)``: every operation a code mode
        script can call, called directly from Python as this client."""
        if self._api is None:
            self._api = Api(self.transport)
        return self._api

    def execute(
        self,
        code: str,
        *,
        wait_seconds: float = 30,
        poll_interval: float = 1.0,
        timeout: Optional[float] = None,
        wait_for_approval: bool = False,
        raise_on_failure: bool = True,
        idempotency_key: Optional[str] = None,
    ) -> Task:
        """Runs a TypeScript or JavaScript script on the server against your typed API (code mode) and
        returns its task once it succeeded or failed.

        The script sees ``sandscale.<namespace>.<fn>(args)`` and ``vault.ref(...)``, may ``await`` and
        ``return``; its return value is ``task.result``. The server answers within ``wait_seconds``
        (at most 30) or the SDK reads the task again until it ends. A task that waits on a person's
        approval is returned in state ``awaiting_approval`` unless ``wait_for_approval``. A failed
        task raises :class:`TaskFailedError` (``raise_on_failure=False`` returns it instead);
        ``timeout`` (seconds, default none) raises :class:`TaskTimeoutError` with the task still
        running on the server."""
        return _execute(
            self.transport,
            self.tasks,
            code,
            wait_seconds=wait_seconds,
            poll_interval=poll_interval,
            timeout=timeout,
            wait_for_approval=wait_for_approval,
            raise_on_failure=raise_on_failure,
            idempotency_key=idempotency_key,
        )

    def search(self, code: str) -> SearchResult:
        """Runs a script against the typed API as data (``api.namespaces[ns].functions[fn]``,
        ``api.find("words", limit)``) and returns what it returned. A script failure raises
        :class:`InvalidRequestError` (422) with ``details`` ``{line, column}``."""
        return _search(self.transport, code)

    def call(
        self,
        operation: str,
        args: Optional[Mapping[str, Any]] = None,
        *,
        region: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        approval_id: Optional[str] = None,
    ) -> Any:
        """Runs any operation of the Sandscale API by its catalogue name (``operations()`` lists them with their
        arguments), for what the typed methods do not cover. The server decides everything else. ``approval_id``
        repeats a call its person approved (an :class:`ApprovalPendingError` gave it)."""
        return _call(self.transport, operation, args, region=region, idempotency_key=idempotency_key, approval_id=approval_id)

    def regions(self) -> list[RegionInfo]:
        """The regions the server lists (public), each with its status and API URL. A call that names no
        region goes to the organization's home region: a ``421 wrong_region`` answer's ``region_url`` is
        followed once and remembered (on api.sandscale.dev only Sandscale's regional APIs are followed)."""
        return self.account.regions()

    def capabilities(self, *, region: Optional[str] = None) -> Capabilities:
        """What this account can do here now: the plan, its limits (vCPU, memory, concurrent boxes, time to
        live, network modes), the templates that start and what is in them, the regions and the vCPU-hour
        balance with the time it resets. The server decides every figure."""
        return _capabilities(self.transport, region)

    def close(self) -> None:
        self.transport.close()

    def __enter__(self) -> "Sandscale":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


__all__ = [
    "END_RESTORE_FAILED",
    "SANDBOX_RESTORING",
    "SandboxRestore",
    "UploadFolderResult",
    "UploadLink",
    "UploadLinkResult",
    "Blobs",
    "InvoiceDownload",
    "StreamEvent",
    "AgentPermissions",
    "Network",
    "NetworkDefaults",
    "NetworkSettings",
    "ApprovalPendingError",
    "PrivateNetwork",
    "PrivateNetworkList",
    "PrivateNetworkMember",
    "PrivateNetworkMembership",
    "PrivateNetworkPolicy",
    "PrivateNetworks",
    "PrivateService",
    "PrivateServiceRef",
    "PrivateServices",
    "Egress",
    "EgressPolicy",
    "EgressPush",
    "EgressRule",
    "EffectiveEgress",
    "ProjectEgressPolicy",
    "AsyncCommandHandle",
    "AsyncSandboxes",
    "AsyncSandboxHandle",
    "AsyncSandscale",
    "CommandHandle",
    "SandboxCommands",
    "SandboxFiles",
    "SandboxHandle",
    "SandboxSessions",
    "CommandInfo",
    "FileInfo",
    "FileListing",
    "ForkPage",
    "ListEntry",
    "MetricSample",
    "SandboxLifetime",
    "SandboxMetrics",
    "WriteEntry",

    "Api",
    "ApiArgumentError",
    "ApiErrorInfo",
    "ApiFunction",
    "ApiNamespace",
    "CodePolicy",
    "CodePolicyService",
    "ConsoleLine",
    "PendingApproval",
    "SearchResult",
    "Task",
    "TaskError",
    "TaskFailedError",
    "TaskTimeoutError",
    "Tasks",
    "operations",
    "AccountExistsError",
    "Capabilities",
    "ProcessInfo",
    "ProcessLogs",
    "ProcessStart",
    "CodeModeUsage",
    "DailyUsage",
    "FairUseLimit",
    "LimitInfo",
    "PlanRefusal",
    "FreeAlreadyClaimedError",
    "FreeDailyLimitError",
    "FreeMonthlyLimitError",
    "FreeNewAccountLimitError",
    "GithubLinkStart",
    "Identity",
    "PeriodUsage",
    "RampUsage",
    "UsageLimits",
    "Sandscale",
    "BUILTIN_TEMPLATES",
    "Sandboxes",
    "Parallel",
    "QueuedStart",
    "CreateManyResult",
    "BoxRun",
    "RunsResult",
    "Shard",
    "ShardResult",
    "Volumes",
    "Caches",
    "Workspaces",
    "WorkspaceExecResult",
    "WorkspaceRun",
    "WorkspaceRunOutput",
    "WorkspaceRunStart",
    "Workstations",
    "BuildHosts",
    "Transport",
    "DEFAULT_BASE_URL",
    "SANDSCALE_REGION_URLS",
    "VERSION",
    "SandscaleError",
    "ConfigurationError",
    "APIConnectionError",
    "AuthenticationError",
    "ConflictError",
    "EntitlementError",
    "InvalidRequestError",
    "KillSwitchError",
    "LimitExceededError",
    "NotFoundError",
    "PermissionDeniedError",
    "RateLimitError",
    "RegionError",
    "ServerError",
    "DependencyCache",
    "CacheResult",
    "ConnectInfo",
    "FileEntry",
    "Lease",
    "LeaseConnectInfo",
    "ListResult",
    "OutputChunk",
    "Pool",
    "RegionPage",
    "RunEnd",
    "BatchCommandResult",
    "BatchResult",
    "Notice",
    "RunOutput",
    "RunResult",
    "Sandbox",
    "RepoCheckout",
    "BatchStart",
    "SnapshotBatch",
    "RepoCacheResult",
    "Snapshot",
    "SandboxActivity",
    "ActivityDay",
    "ComputeActivity",
    "ComputeActivityDay",
    "ComputeActivityGroup",
    "ComputeKind",
    "Fork",
    "ForkChild",
    "ForkNotice",
    "SSHCertificate",
    "VaultEnvRef",
    "Volume",
    "VolumeAttachment",
    "Workspace",
    "WorkspaceBuild",
    "Account",
    "TraceCost",
    "NoncurrentVersionExpiration",
    "BucketUsage",
    "BucketEndpoints",
    "ApiKeyLimits",
    "AppShareResult",
    "Policy",
    "Snapshots",
    "Templates",
    "Traces",
    "Webhooks",
    "Objects",
    "LabHosts",
    "AgentCloud",
    "verify_webhook_signature",
    "SandboxWakingError",
    "ImageUpdatingError",
    "ServiceUnavailableError",
    "AccessKey",
    "AgentTask",
    "ApiKey",
    "ApiKeyList",
    "BackupVerification",
    "Billing",
    "Bucket",
    "BucketList",
    "CacheEntry",
    "CacheView",
    "Checkout",
    "CreatedAccessKey",
    "CreatedApiKey",
    "CreatedWebhook",
    "CreditBalance",
    "DefaultRetention",
    "LabHost",
    "LeaseArtifact",
    "LeaseRun",
    "LifecycleRule",
    "ObjectsLimits",
    "OpenLink",
    "PlanOffer",
    "PlanState",
    "PortExposure",
    "PreviewLink",
    "PublicPreviewStatus",
    "RegionInfo",
    "SandboxPolicy",
    "SandboxSshCertificate",
    "SandboxSshInfo",
    "SnapshotList",
    "SnapshotUsage",
    "Template",
    "TemplateBuild",
    "TemplateBuildStatus",
    "Trace",
    "TraceBox",
    "TraceCommand",
    "TraceEvent",
    "TraceExport",
    "TraceExportTest",
    "TraceFile",
    "TraceSpan",
    "TraceSummary",
    "Usage",
    "Webhook",
    "WebhookDelivery",
    "WorkspaceApp",
    "WorkspaceBackup",
]
