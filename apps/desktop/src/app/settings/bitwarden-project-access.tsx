import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useRef, useState } from 'react'

import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { ErrorState } from '@/components/ui/error-state'
import { Loader } from '@/components/ui/loader'
import { SearchField } from '@/components/ui/search-field'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { useI18n } from '@/i18n'
import { bitwardenProjectAccessCopy } from '@/i18n/bitwarden-project-access'
import { isMissingRpcMethod } from '@/lib/gateway-rpc'
import { requestGatewayForAgent } from '@/store/gateway'
import type { ProjectsPayload } from '@/types/hermes'

import { ListRow } from './primitives'
import type { VaultSource } from './vault-settings'

interface Metadata {
  items: { id: string; label: string; kind: string }[]
  identity: string | null
  organizations: { id: string; label: string }[]
  collections: { id: string; label: string; organization_id: string }[]
  selection: SourceSelection | null
}
interface SourceSelection {
  organization_id: string | null
  collection_id: string | null
  personal: boolean
}

function supportsSources(data: Metadata | undefined): data is Metadata {
  return !!data && Array.isArray(data.organizations) && Array.isArray(data.collections) && 'selection' in data
}

interface Access {
  item_ids: string[]
}
interface Owner {
  connectionId: string | null
  scopeProfile: string
}
interface Props extends Owner {
  source: VaultSource
  online: boolean
}
interface GrantChange {
  itemId: string
  enabled: boolean
}
interface ProjectItemsProps extends Owner {
  metadata: Metadata
  source: VaultSource
  projectId: string
  online: boolean
}

function useAccessCopy() {
  const { locale } = useI18n()

  return bitwardenProjectAccessCopy[locale as keyof typeof bitwardenProjectAccessCopy] ?? bitwardenProjectAccessCopy.en
}

function useOwnerRequest({ connectionId, scopeProfile }: Owner) {
  return useCallback(
    <T,>(method: string, params: Record<string, unknown> = {}) =>
      requestGatewayForAgent<T>(connectionId, scopeProfile, method, params, undefined, undefined, {
        spawnPriority: 'foreground'
      }),
    [connectionId, scopeProfile]
  )
}

function useCurrentContext() {
  const current = useRef(true)

  // Request callbacks outlive an unmounted owner, project, account or source.
  // eslint-disable-next-line no-restricted-syntax
  useEffect(() => {
    current.current = true

    return () => {
      current.current = false
    }
  }, [])

  return current
}

function useInventory({ connectionId, scopeProfile, source, online }: Props) {
  const request = useOwnerRequest({ connectionId, scopeProfile })
  const client = useQueryClient()
  const current = useCurrentContext()
  const metadataKey = ['bitwarden-metadata', connectionId, scopeProfile] as const
  const accessOwnerKey = ['bitwarden-project-access', connectionId, scopeProfile] as const

  const metadata = useQuery({
    queryKey: metadataKey,
    enabled: online,
    retry: false,
    queryFn: () => request<Metadata>('vault.bitwarden.items')
  })

  const projects = useQuery({
    queryKey: ['bitwarden-projects', connectionId, scopeProfile],
    enabled: online,
    retry: false,
    queryFn: () => request<ProjectsPayload>('projects.list', { profile: scopeProfile })
  })

  const sync = useMutation({
    mutationFn: (selection?: SourceSelection | null) =>
      request<Metadata>('vault.bitwarden.sync', selection === undefined ? {} : { selection }),
    onSuccess: async result => {
      if (!current.current) {
        return
      }

      // A cached read started before sync must never restore the previous account's metadata.
      await client.cancelQueries({ queryKey: metadataKey })
      await client.cancelQueries({ queryKey: accessOwnerKey })
      client.setQueryData(metadataKey, result)
      await client.invalidateQueries({ queryKey: accessOwnerKey })
    },
    onError: async () => {
      if (!current.current) {
        return
      }

      // An account/server change can revoke cached access before the sync itself fails.
      await client.invalidateQueries({ queryKey: metadataKey })
      await client.invalidateQueries({ queryKey: accessOwnerKey })
    }
  })

  const error =
    [metadata.error, projects.error, sync.error].find(isMissingRpcMethod) ??
    metadata.error ??
    projects.error ??
    sync.error

  const unavailable = (!!error && isMissingRpcMethod(error)) || (!!metadata.data && !supportsSources(metadata.data))
  const canSync = online && source.installed && source.enabled && source.unlocked && !sync.isPending
  const retryDisabled = !online || (!!sync.error && !unavailable && !canSync)

  const retry = () => {
    if (sync.error && !unavailable) {
      sync.mutate(sync.variables)
    } else {
      sync.reset()
      void metadata.refetch()
      void projects.refetch()
    }
  }

  return { metadata, projects, sync, error, unavailable, canSync, retryDisabled, retry }
}

export function BitwardenProjectAccess(props: Props) {
  const { connectionId, scopeProfile, online } = props
  const copy = useAccessCopy()
  const inventory = useInventory(props)
  const { metadata, projects, sync, error, unavailable, canSync } = inventory
  const [projectId, setProjectId] = useState('')
  const availableProjects = (projects.data?.projects ?? []).filter(project => !project.archived)
  const selectedProject = availableProjects.find(project => project.id === projectId)?.id ?? ''
  const data = metadata.data

  return (
    <div className="pb-5">
      <SourcePicker
        disabled={!canSync || unavailable}
        key={JSON.stringify([connectionId, scopeProfile, data?.identity, data?.selection])}
        metadata={supportsSources(data) ? data : undefined}
        onApply={selection => sync.mutate(selection)}
        onSync={() => sync.mutate()}
      />
      <ListRow
        action={
          <Select onValueChange={setProjectId} value={selectedProject}>
            <SelectTrigger
              aria-label={copy.project}
              className="w-60 max-w-full"
              disabled={!online || !availableProjects.length}
            >
              <SelectValue placeholder={copy.choose} />
            </SelectTrigger>
            <SelectContent>
              {availableProjects.map(project => (
                <SelectItem key={project.id} value={project.id}>
                  {project.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        }
        description={
          <>
            <p>{copy.stage}</p>
            {projects.data && !availableProjects.length && <p className="mt-1">{copy.noProjects}</p>}
          </>
        }
        title={copy.project}
      />
      <InventoryFeedback inventory={inventory} />
      {supportsSources(data) && data.selection && (
        <ProjectItems
          connectionId={connectionId}
          key={JSON.stringify([connectionId, scopeProfile, selectedProject, data.identity, data.selection])}
          metadata={data}
          online={online && !sync.isPending && !error}
          projectId={selectedProject}
          scopeProfile={scopeProfile}
          source={props.source}
        />
      )}
    </div>
  )
}

interface InventoryFeedbackProps {
  inventory: ReturnType<typeof useInventory>
}

function InventoryFeedback({ inventory }: InventoryFeedbackProps) {
  const copy = useAccessCopy()
  const { metadata, projects, sync, error, unavailable, retryDisabled, retry } = inventory

  return (
    <>
      {unavailable && !error && <ErrorState title={copy.unavailable} />}
      <AccessRecovery disabled={retryDisabled} error={error} onRetry={retry} />
      {(metadata.isFetching || projects.isFetching || sync.isPending) && <Loader label={copy.project} />}
      {metadata.data?.items.length === 0 && <p className="text-xs text-(--ui-text-tertiary)">{copy.empty}</p>}
    </>
  )
}

interface SourcePickerProps {
  metadata: Metadata | undefined
  disabled: boolean
  onApply: (selection: SourceSelection | null) => void
  onSync: () => void
}

function sourceSelectionKey(selection: SourceSelection | null | undefined) {
  return selection ? JSON.stringify([selection.organization_id, selection.collection_id, selection.personal]) : 'none'
}

function sourceOption(selection: SourceSelection | null) {
  if (!selection) {
    return 'none'
  }

  return selection.personal ? 'personal' : `org:${selection.organization_id}`
}

function SourcePicker({ metadata, disabled, onApply, onSync }: SourcePickerProps) {
  const copy = useAccessCopy()
  const [pending, setPending] = useState<SourceSelection | null>(metadata?.selection ?? null)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const changed = sourceSelectionKey(pending) !== sourceSelectionKey(metadata?.selection)

  const sourceValue = sourceOption(pending)

  const folders = metadata?.collections.filter(folder => folder.organization_id === pending?.organization_id) ?? []

  const apply = () => {
    if (disabled || !changed) {
      return
    }

    if (metadata?.selection) {
      setConfirmOpen(true)
    } else {
      onApply(pending)
    }
  }

  return (
    <div className="mb-3">
      <ListRow
        action={
          <Select
            onValueChange={value => {
              if (value === 'none') {
                setPending(null)
              } else {
                setPending({
                  organization_id: value === 'personal' ? null : value.slice(4),
                  collection_id: null,
                  personal: value === 'personal'
                })
              }
            }}
            value={sourceValue}
          >
            <SelectTrigger
              aria-label={copy.vault}
              className="w-60 max-w-full"
              disabled={disabled || !metadata?.identity}
            >
              <SelectValue placeholder={copy.chooseVault} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">{copy.chooseVault}</SelectItem>
              {metadata?.organizations.map(org => (
                <SelectItem key={org.id} value={`org:${org.id}`}>
                  {org.label}
                </SelectItem>
              ))}
              <SelectItem value="personal">{copy.personal}</SelectItem>
            </SelectContent>
          </Select>
        }
        description={!metadata?.selection ? copy.sourceHelp : undefined}
        title={copy.vault}
      />
      <ListRow
        action={
          <Select
            onValueChange={value =>
              setPending(current => current && { ...current, collection_id: value === 'all' ? null : value })
            }
            value={pending?.collection_id ?? 'all'}
          >
            <SelectTrigger
              aria-label={copy.folder}
              className="w-60 max-w-full"
              disabled={disabled || !pending?.organization_id}
            >
              <SelectValue placeholder={copy.allFolders} />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{copy.allFolders}</SelectItem>
              {folders.map(folder => (
                <SelectItem key={folder.id} value={folder.id}>
                  {folder.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        }
        title={copy.folder}
      />
      <div className="flex flex-wrap justify-end gap-2 py-3">
        <Button disabled={disabled} onClick={onSync} size="sm" type="button" variant="ghost">
          {copy.sync}
        </Button>
        <Button disabled={disabled || !changed} onClick={apply} size="sm" type="button" variant="outline">
          {copy.apply}
        </Button>
      </div>
      <ConfirmDialog
        confirmLabel={copy.apply}
        description={copy.sourceWarning}
        dismissOnConfirm
        onClose={() => setConfirmOpen(false)}
        onConfirm={() => {
          if (!disabled) {
            onApply(pending)
          }
        }}
        open={confirmOpen}
        title={copy.apply}
      />
    </div>
  )
}

function useProjectAccess({ connectionId, scopeProfile, metadata, projectId, online }: ProjectItemsProps) {
  const request = useOwnerRequest({ connectionId, scopeProfile })
  const client = useQueryClient()
  const current = useCurrentContext()

  const queryKey = [
    'bitwarden-project-access',
    connectionId,
    scopeProfile,
    projectId,
    metadata.identity,
    metadata.selection
  ] as const

  const metadataKey = ['bitwarden-metadata', connectionId, scopeProfile] as const
  const ready = online && !!projectId && !!metadata.identity
  const [optimistic, setOptimistic] = useState<GrantChange | null>(null)

  const grants = useQuery({
    queryKey,
    enabled: ready && optimistic === null,
    retry: false,
    queryFn: async () => {
      try {
        return await request<Access>('vault.project_access.list', { project_id: projectId })
      } finally {
        // The backend checks account identity here and may revoke its metadata even on failure.
        void client.invalidateQueries({ queryKey: metadataKey })
      }
    }
  })

  const update = useMutation({
    onMutate: async value => {
      setOptimistic(value)
      // A read begun before the write must never restore the old grant afterwards.
      await client.cancelQueries({ queryKey })
    },
    mutationFn: ({ itemId, enabled }: GrantChange) =>
      request<Access>('vault.project_access.set', { project_id: projectId, item_id: itemId, enabled }),
    onSuccess: result => {
      if (!current.current) {
        return
      }

      client.setQueryData(queryKey, result)
    },
    onError: async () => {
      if (!current.current) {
        return
      }

      await client.invalidateQueries({ queryKey: metadataKey })
      await client.invalidateQueries({ queryKey })
    },
    onSettled: async () => {
      if (!current.current) {
        return
      }

      // Keep automatic reads fenced until the post-write authoritative refresh completes.
      await client.cancelQueries({ queryKey })
      await grants.refetch()

      if (current.current) {
        setOptimistic(null)
      }
    }
  })

  const error = grants.error ?? update.error
  const disabled = !ready || !grants.data || grants.isFetching || update.isPending || !!error

  const change = (value: GrantChange) => {
    setOptimistic(value)
    update.mutate(value)
  }

  const retry = () => {
    if (update.error && !isMissingRpcMethod(update.error) && update.variables) {
      update.mutate(update.variables)
    } else {
      update.reset()
      void grants.refetch()
    }
  }

  return { grants, update, optimistic, ready, disabled, error, change, retry }
}

function ProjectItems(props: ProjectItemsProps) {
  const [search, setSearch] = useState('')
  const copy = useAccessCopy()
  const { grants, update, optimistic, ready, disabled, error, change, retry } = useProjectAccess(props)

  return (
    <div>
      {(grants.isFetching || update.isPending) && <Loader label={copy.project} />}
      <AccessRecovery disabled={!ready} error={error} onRetry={retry} />
      <ListRow
        action={
          <SearchField
            containerClassName="w-60 max-w-full"
            onChange={setSearch}
            placeholder={copy.search}
            value={search}
          />
        }
        description={copy.testHelp}
        title={copy.items}
        wide
      />
      {props.metadata.items
        .filter(item => item.label.toLocaleLowerCase().includes(search.trim().toLocaleLowerCase()))
        .map(item => (
          <ListRow
            action={
              <span className="flex items-center justify-end gap-2">
                {item.kind === 'login' && (
                  <AccessDiagnostic
                    connectionId={props.connectionId}
                    enabled={
                      !disabled &&
                      props.source.installed &&
                      props.source.enabled &&
                      props.source.unlocked &&
                      (grants.data?.item_ids.includes(item.id) ?? false)
                    }
                    itemId={item.id}
                    key={JSON.stringify([
                      props.online,
                      props.source.installed,
                      props.source.enabled,
                      props.source.unlocked,
                      grants.data?.item_ids.includes(item.id)
                    ])}
                    projectId={props.projectId}
                    scopeProfile={props.scopeProfile}
                  />
                )}
                <Switch
                  aria-label={item.label}
                  checked={
                    optimistic?.itemId === item.id
                      ? optimistic.enabled
                      : (grants.data?.item_ids.includes(item.id) ?? false)
                  }
                  disabled={disabled}
                  onCheckedChange={enabled => change({ itemId: item.id, enabled })}
                  size="xs"
                />
              </span>
            }
            key={item.id}
            title={item.label}
          />
        ))}
    </div>
  )
}

interface AccessDiagnosticProps extends Owner {
  projectId: string
  itemId: string
  enabled: boolean
}

interface DiagnosticResult {
  success: boolean
  operation: 'local_auth_probe'
}

function AccessDiagnostic({ connectionId, scopeProfile, projectId, itemId, enabled }: AccessDiagnosticProps) {
  const copy = useAccessCopy()
  const request = useOwnerRequest({ connectionId, scopeProfile })
  const client = useQueryClient()
  const current = useCurrentContext()
  const pending = useRef(false)
  const [feedback, setFeedback] = useState<'passed' | 'failed' | null>(null)

  const diagnostic = useMutation({
    retry: false,
    mutationFn: (params: { project_id: string; item_id: string }) =>
      request<DiagnosticResult>('vault.project_access.test', params),
    onSuccess: result => {
      if (current.current) {
        setFeedback(result.success === true && result.operation === 'local_auth_probe' ? 'passed' : 'failed')
      }
    },
    onError: async () => {
      if (!current.current) {
        return
      }

      setFeedback('failed')
      // A diagnostic can discover a new account and revoke all of this owner's cached grants.
      await Promise.all([
        client.invalidateQueries({ queryKey: ['bitwarden-metadata', connectionId, scopeProfile] }),
        client.invalidateQueries({ queryKey: ['bitwarden-project-access', connectionId, scopeProfile] })
      ])
    },
    onSettled: () => {
      pending.current = false
    }
  })

  return (
    <span className="flex max-w-60 flex-col items-end gap-1">
      <Button
        disabled={!enabled || diagnostic.isPending}
        onClick={() => {
          if (!enabled || pending.current) {
            return
          }

          pending.current = true
          setFeedback(null)
          diagnostic.mutate({ project_id: projectId, item_id: itemId })
        }}
        size="sm"
        type="button"
        variant="ghost"
      >
        {diagnostic.isPending ? copy.testing : copy.testAccess}
      </Button>
      {feedback && (
        <span className="text-xs text-(--ui-text-tertiary)" role="status">
          {feedback === 'passed' ? copy.testPassed : copy.testFailed}
        </span>
      )}
    </span>
  )
}

interface AccessRecoveryProps {
  error: unknown
  disabled: boolean
  onRetry: () => void
}

function AccessRecovery({ error, disabled, onRetry }: AccessRecoveryProps) {
  const copy = useAccessCopy()
  const { t } = useI18n()

  if (!error) {
    return null
  }

  return (
    <ErrorState title={isMissingRpcMethod(error) ? copy.unavailable : copy.failed}>
      <Button disabled={disabled} onClick={onRetry} size="sm" type="button" variant="ghost">
        {t.common.retry}
      </Button>
    </ErrorState>
  )
}
