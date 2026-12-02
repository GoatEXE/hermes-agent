import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import { stubMenuDomApis, stubResizeObserver } from '@/test/jsdom'

const { request } = vi.hoisted(() => ({ request: vi.fn() }))
vi.mock('@/store/gateway', async original => ({
  ...(await original<Record<string, unknown>>()),
  requestGatewayForAgent: request
}))
import { $activeGatewayProfile } from '@/store/profile'
import { $connection, $gatewayState } from '@/store/session'

import { VaultSettings } from './vault-settings'

stubResizeObserver()
stubMenuDomApis()
let client: QueryClient

const source = {
  name: 'bitwarden',
  display_name: 'Bitwarden',
  installed: true,
  enabled: true,
  unlocked: true,
  needs_unlock: true
}

let sources = [source, { ...source, name: 'onepassword', display_name: '1Password' }]
let respond: (method: string, params: Record<string, unknown>) => Promise<unknown>
const selection = { organization_id: 'org-1', collection_id: null, personal: false }

const metadata = {
  identity: 'account-1',
  items: [{ id: 'item-1', label: 'Deployment key', kind: 'secret' }],
  organizations: [
    { id: 'org-1', label: 'Company' },
    { id: 'org-2', label: 'Other organization' }
  ],
  collections: [
    { id: 'folder-1', label: 'Engineering', organization_id: 'org-1' },
    { id: 'folder-2', label: 'Finance', organization_id: 'org-2' }
  ],
  selection
}

function mount(subpage?: string) {
  return render(
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <VaultSettings subpage={subpage} />
      </QueryClientProvider>
    </MemoryRouter>
  )
}

async function chooseProject(name = 'Research') {
  const trigger = await screen.findByRole('combobox', { name: 'Hermes project' })
  await waitFor(() => expect((trigger as HTMLButtonElement).disabled).toBe(false))
  fireEvent.keyDown(trigger, { key: 'ArrowDown' })
  fireEvent.click(await screen.findByRole('option', { name }))
}

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  sources = [source, { ...source, name: 'onepassword', display_name: '1Password' }]
  $connection.set({ connectionId: 'owner-device', mode: 'local' } as never)
  $activeGatewayProfile.set('research')
  $gatewayState.set('open')

  let granted = false

  respond = async (method, params) => {
    if (method === 'vault.sources') {
      return { sources }
    }

    if (method === 'vault.bitwarden.items') {
      return metadata
    }

    if (method === 'projects.list') {
      return {
        projects: [
          { id: 'p_one', name: 'Research', archived: false },
          { id: 'p_old', name: 'Archived', archived: true }
        ],
        active_project_id: 'p_one'
      }
    }

    if (method === 'vault.project_access.list') {
      return { item_ids: granted ? ['item-1'] : [] }
    }

    if (method === 'vault.project_access.set') {
      granted = params.enabled === true

      return { item_ids: granted ? ['item-1'] : [] }
    }

    if (method === 'vault.bitwarden.sync') {
      return metadata
    }

    return { items: [] }
  }

  request.mockReset().mockImplementation((_connection, _profile, method, params) => respond(method, params))
})
afterEach(() => {
  cleanup()
  client.clear()
})

it('runs an owner-routed local diagnostic only for an explicitly granted login', async () => {
  const base = respond

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.items') {
      return {
        ...metadata,
        items: [
          { id: 'item-1', label: 'Test login', kind: 'login' },
          ...metadata.items.slice(0, 1).map(item => ({ ...item, id: 'note', kind: 'secure_note' }))
        ]
      }
    }

    if (method === 'vault.project_access.test') {
      return { success: true, operation: 'local_auth_probe' }
    }

    return base(method, params)
  }

  mount('sources')
  await screen.findByRole('button', { name: 'Test access' })
  const button = () => screen.getByRole('button', { name: 'Test access' })
  expect((button() as HTMLButtonElement).disabled).toBe(true)
  expect(screen.getAllByRole('button', { name: 'Test access' })).toHaveLength(1)
  await chooseProject()
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Test login' }) as HTMLButtonElement).disabled).toBe(false)
  )
  expect((button() as HTMLButtonElement).disabled).toBe(true)
  fireEvent.click(screen.getByRole('switch', { name: 'Test login' }))
  await waitFor(() => expect((button() as HTMLButtonElement).disabled).toBe(false))
  fireEvent.click(button())
  expect(await screen.findByText('Local diagnostic passed. No external service was contacted.')).toBeTruthy()
  expect(screen.getByText('Diagnostic only: this does not verify credentials with an external service.')).toBeTruthy()
  expect(request).toHaveBeenCalledWith(
    'owner-device',
    'research',
    'vault.project_access.test',
    { project_id: 'p_one', item_id: 'item-1' },
    undefined,
    undefined,
    { spawnPriority: 'foreground' }
  )
})

async function prepareDiagnostic(enabled = true) {
  const base = respond

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.items') {
      return { ...metadata, items: [{ id: 'item-1', label: 'Test login', kind: 'login' }] }
    }

    if (method === 'vault.project_access.list') {
      return { item_ids: ['item-1'] }
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Test login' }) as HTMLButtonElement).disabled).toBe(false)
  )
  expect((screen.getByRole('button', { name: 'Test access' }) as HTMLButtonElement).disabled).toBe(!enabled)
}

it.each(['installed', 'enabled', 'unlocked'] as const)(
  'requires an %s source for diagnostics without disabling grant revocation',
  async flag => {
    sources = [{ ...source, [flag]: false }, sources[1]]
    const base = respond
    respond = async (method, params) =>
      method === 'vault.project_access.test' ? { success: true, operation: 'local_auth_probe' } : base(method, params)
    await prepareDiagnostic(false)
    fireEvent.click(screen.getByRole('button', { name: 'Test access' }))
    expect(request.mock.calls.some(call => call[2] === 'vault.project_access.test')).toBe(false)
    fireEvent.click(screen.getByRole('switch', { name: 'Test login' }))
    await waitFor(() =>
      expect(request.mock.calls.some(call => call[2] === 'vault.project_access.set' && call[3].enabled === false)).toBe(
        true
      )
    )
  }
)

it.each(['rejected', 'denied', 'unexpected operation'])(
  'shows only fixed safe diagnostic failure copy for %s and permits retry',
  async outcome => {
    const base = respond

    respond = async (method, params) => {
      if (method === 'vault.project_access.test') {
        if (outcome === 'rejected') {
          throw new Error('private-secret-value')
        }

        return {
          success: outcome !== 'denied',
          operation: outcome === 'unexpected operation' ? 'private-secret-value' : 'local_auth_probe'
        }
      }

      return base(method, params)
    }

    client.setDefaultOptions({ mutations: { retry: 1, retryDelay: 0 } })
    await prepareDiagnostic()
    fireEvent.click(screen.getByRole('button', { name: 'Test access' }))
    expect(await screen.findByText('Local diagnostic failed. Try again.')).toBeTruthy()
    expect(request.mock.calls.filter(call => call[2] === 'vault.project_access.test')).toHaveLength(1)
    expect(screen.queryByText(/private-secret-value/)).toBeNull()
    expect(screen.queryByText('Local diagnostic passed. No external service was contacted.')).toBeNull()
    expect((screen.getByRole('button', { name: 'Test access' }) as HTMLButtonElement).disabled).toBe(false)
  }
)

it.each(
  ['connection', 'profile', 'project', 'account', 'source', 'locked', 'offline'].flatMap(context =>
    ['success', 'failure'].map(outcome => ({ context, outcome }))
  )
)(
  'suppresses stale $outcome after $context changes and prevents duplicate diagnostics',
  async ({ context, outcome }) => {
    // Each context transition returns to its original identity before completion.
    const base = respond
    let finish!: (value: unknown) => void
    let fail!: (error: Error) => void

    const pending = new Promise((resolve, reject) => {
      finish = resolve
      fail = reject
    })

    respond = async (method, params) => (method === 'vault.project_access.test' ? pending : base(method, params))
    await prepareDiagnostic()
    const button = screen.getByRole('button', { name: 'Test access' })
    fireEvent.click(button)
    fireEvent.click(button)
    await screen.findByRole('button', { name: 'Testing…' })
    expect((screen.getByRole('button', { name: 'Testing…' }) as HTMLButtonElement).disabled).toBe(true)
    await waitFor(() =>
      expect(request.mock.calls.filter(call => call[2] === 'vault.project_access.test')).toHaveLength(1)
    )

    if (context === 'project') {
      act(() =>
        client.setQueriesData(
          { queryKey: ['bitwarden-projects'] },
          {
            projects: [
              { id: 'p_one', name: 'Research' },
              { id: 'p_two', name: 'Other project' }
            ]
          }
        )
      )
      await chooseProject('Other project')
      await chooseProject()
    } else if (context === 'connection' || context === 'profile') {
      act(() => {
        if (context === 'connection') {
          $connection.set({ connectionId: 'other-device', mode: 'local' } as never)
        } else {
          $activeGatewayProfile.set('other-profile')
        }
      })
      await screen.findByRole('combobox', { name: 'Hermes project' })
      await chooseProject()
      act(() => {
        if (context === 'connection') {
          $connection.set({ connectionId: 'owner-device', mode: 'local' } as never)
        } else {
          $activeGatewayProfile.set('research')
        }
      })
      await chooseProject()
    } else if (context === 'account' || context === 'source') {
      for (const changed of [true, false]) {
        act(() =>
          client.setQueriesData(
            { queryKey: ['bitwarden-metadata'] },
            {
              ...metadata,
              items: [{ id: 'item-1', label: 'Test login', kind: 'login' }],
              identity: context === 'account' && changed ? 'account-2' : metadata.identity,
              selection: context === 'source' && changed ? { ...selection, organization_id: 'org-2' } : selection
            }
          )
        )
        await waitFor(() => expect(screen.queryByRole('button', { name: 'Testing…' })).toBeNull())
      }
    } else if (context === 'locked') {
      for (const unlocked of [false, true]) {
        act(() => client.setQueriesData({ queryKey: ['vault-sources'] }, [{ ...source, unlocked }, sources[1]]))
        await waitFor(() => expect(screen.queryByRole('button', { name: 'Testing…' })).toBeNull())
      }
    } else {
      act(() => $gatewayState.set('closed'))
      await waitFor(() => expect(screen.queryByRole('button', { name: 'Testing…' })).toBeNull())
      act(() => $gatewayState.set('open'))
    }

    await act(async () => {
      if (outcome === 'success') {
        finish({ success: true, operation: 'local_auth_probe' })
      } else {
        fail(new Error('private-secret-value'))
      }

      await pending.catch(() => {})
    })
    await waitFor(() => expect(client.isMutating()).toBe(0))
    expect(screen.queryByText('Local diagnostic passed. No external service was contacted.')).toBeNull()
    expect(screen.queryByText('Local diagnostic failed. Try again.')).toBeNull()
    expect(screen.queryByText(/private-secret-value/)).toBeNull()
  }
)

it.each(['before', 'during'])(
  'keeps revocation authoritative when a stale grant read starts %s the write',
  async timing => {
    const base = respond
    let revoked = false
    let readCount = 0
    let finishWrite!: () => void
    let finishRead!: (value: unknown) => void

    const staleRead = new Promise(resolve => {
      finishRead = resolve
    })

    const write = new Promise(resolve => {
      finishWrite = () => {
        revoked = true
        resolve({ item_ids: [] })
      }
    })

    respond = async (method, params) => {
      if (method === 'vault.bitwarden.items') {
        return { ...metadata, items: [{ id: 'item-1', label: 'Test login', kind: 'login' }] }
      }

      if (method === 'vault.project_access.list') {
        readCount += 1

        return readCount > 1 && !revoked ? staleRead : { item_ids: revoked ? [] : ['item-1'] }
      }

      if (method === 'vault.project_access.set') {
        return write
      }

      return base(method, params)
    }

    mount('sources')
    await chooseProject()
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'Test access' }) as HTMLButtonElement).disabled).toBe(false)
    )
    const toggle = screen.getByRole('switch', { name: 'Test login' })

    if (timing === 'before') {
      act(() => {
        void client.invalidateQueries({ queryKey: ['bitwarden-project-access'] })
        fireEvent.click(toggle)
      })
    } else {
      fireEvent.click(toggle)
      await waitFor(() => expect(request.mock.calls.some(call => call[2] === 'vault.project_access.set')).toBe(true))
      await act(async () => {
        void client.invalidateQueries({ queryKey: ['bitwarden-project-access'] })
      })
    }

    await act(async () => {
      finishWrite()
      await write
    })
    await waitFor(() => expect(client.isMutating()).toBe(0))
    await act(async () => {
      finishRead({ item_ids: ['item-1'] })
      await staleRead
    })
    await waitFor(() => expect(client.isFetching()).toBe(0))
    expect(screen.getByRole('switch', { name: 'Test login' }).getAttribute('aria-checked')).toBe('false')
    expect((screen.getByRole('button', { name: 'Test access' }) as HTMLButtonElement).disabled).toBe(true)
    expect(readCount).toBeGreaterThanOrEqual(2)
  }
)

it('refreshes owner metadata and grants when a diagnostic detects an account change', async () => {
  const base = respond
  let cleared = false
  let grantReads = 0

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.items') {
      return {
        ...metadata,
        identity: cleared ? null : metadata.identity,
        items: cleared ? [] : [{ id: 'item-1', label: 'Old account login', kind: 'login' }]
      }
    }

    if (method === 'vault.project_access.list') {
      grantReads += 1

      return { item_ids: cleared ? [] : ['item-1'] }
    }

    if (method === 'vault.project_access.test') {
      cleared = true
      throw new Error('private-account-error')
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  await waitFor(() =>
    expect((screen.getByRole('button', { name: 'Test access' }) as HTMLButtonElement).disabled).toBe(false)
  )
  fireEvent.click(screen.getByRole('button', { name: 'Test access' }))
  await waitFor(() => expect(screen.queryByText('Old account login')).toBeNull())
  expect(screen.queryByRole('switch', { name: 'Old account login' })).toBeNull()
  expect(screen.queryByRole('button', { name: 'Test access' })).toBeNull()
  expect(screen.queryByText(/private-account-error/)).toBeNull()
  expect(await screen.findByText('No cached items. Unlock Bitwarden and sync metadata to get started.')).toBeTruthy()
  expect(grantReads).toBeGreaterThan(1)
  expect(request.mock.calls.every(call => call[0] === 'owner-device' && call[1] === 'research')).toBe(true)
})

it('hides legacy unscoped inventory when the backend lacks source selection', async () => {
  const base = respond
  respond = async (method, params) =>
    method === 'vault.bitwarden.items' ? { identity: 'legacy', items: metadata.items } : base(method, params)
  mount('sources')
  expect(await screen.findByText('Update the connected backend to manage Bitwarden project access.')).toBeTruthy()
  expect(screen.queryByText('Deployment key')).toBeNull()
})

async function chooseSource(label: string, name = 'Bitwarden vault') {
  await screen.findByRole('combobox', { name })
  await waitFor(() => expect((screen.getByRole('combobox', { name }) as HTMLButtonElement).disabled).toBe(false))
  fireEvent.keyDown(screen.getByRole('combobox', { name }), { key: 'ArrowDown' })
  fireEvent.click(await screen.findByRole('option', { name: label }))
}

it('discovers sources without item names and applies only an explicitly chosen shared folder', async () => {
  const base = respond
  let applied = false

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.sync' && params.selection) {
      applied = true
    }

    if (method === 'vault.bitwarden.items' || method === 'vault.bitwarden.sync') {
      return applied
        ? { ...metadata, selection: { ...selection, collection_id: 'folder-1' } }
        : { ...metadata, selection: null }
    }

    return base(method, params)
  }

  mount('sources')
  await screen.findByRole('combobox', { name: 'Bitwarden vault' })
  expect(screen.queryByText('Deployment key')).toBeNull()
  expect((screen.getByRole('button', { name: 'Apply source' }) as HTMLButtonElement).disabled).toBe(true)
  await chooseSource('Company')
  fireEvent.keyDown(screen.getByRole('combobox', { name: 'Shared folder' }), { key: 'ArrowDown' })
  expect(await screen.findByRole('option', { name: 'Engineering' })).toBeTruthy()
  expect(screen.queryByRole('option', { name: 'Finance' })).toBeNull()
  fireEvent.click(screen.getByRole('option', { name: 'Engineering' }))
  expect(request.mock.calls.some(call => call[2] === 'vault.bitwarden.sync')).toBe(false)
  fireEvent.click(screen.getByRole('button', { name: 'Apply source' }))
  await screen.findByText('Deployment key')
  expect(request.mock.calls.filter(call => call[2] === 'vault.bitwarden.sync').map(call => call[3])).toEqual([
    { selection: { organization_id: 'org-1', collection_id: 'folder-1', personal: false } }
  ])
})

it('does not restore a late grant write after switching away and back to a source', async () => {
  const base = respond
  let current = selection
  let finish!: (value: unknown) => void

  const pending = new Promise(resolve => {
    finish = resolve
  })

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.sync') {
      current = params.selection as typeof selection

      return { ...metadata, selection: current }
    }

    if (method === 'vault.bitwarden.items') {
      return { ...metadata, selection: current }
    }

    if (method === 'vault.project_access.set') {
      return pending
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(false)
  )
  fireEvent.click(screen.getByRole('switch', { name: 'Deployment key' }))
  await waitFor(() => expect(request.mock.calls.some(call => call[2] === 'vault.project_access.set')).toBe(true))

  for (const name of ['Other organization', 'Company']) {
    await chooseSource(name)
    fireEvent.click(screen.getByRole('button', { name: 'Apply source' }))
    await screen.findByRole('dialog')
    fireEvent.click(screen.getAllByRole('button', { name: 'Apply source' }).at(-1)!)
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  }

  await act(async () => {
    finish({ item_ids: ['item-1'] })
    await pending
  })
  await waitFor(() => expect(client.isMutating()).toBe(0))
  expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('false')
})

it('keeps source selection disabled until sync discovers the account hierarchy', async () => {
  const base = respond
  let discovered = false

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.sync') {
      discovered = true
    }

    if (method === 'vault.bitwarden.items' || method === 'vault.bitwarden.sync') {
      return discovered
        ? { ...metadata, selection: null, items: [] }
        : { ...metadata, identity: null, organizations: [], collections: [], selection: null, items: [] }
    }

    return base(method, params)
  }

  mount('sources')
  await screen.findByText('No cached items. Unlock Bitwarden and sync metadata to get started.')
  expect((screen.getByRole('combobox', { name: 'Bitwarden vault' }) as HTMLButtonElement).disabled).toBe(true)
  fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
  await chooseSource('My vault (personal)')
  expect(request.mock.calls.filter(call => call[2] === 'vault.bitwarden.sync')).toHaveLength(1)
  expect(screen.queryByText('Deployment key')).toBeNull()
  expect((screen.getByRole('combobox', { name: 'Shared folder' }) as HTMLButtonElement).disabled).toBe(true)
  fireEvent.click(screen.getByRole('button', { name: 'Apply source' }))
  await waitFor(() =>
    expect(request.mock.calls.filter(call => call[2] === 'vault.bitwarden.sync').map(call => call[3])).toEqual([
      {},
      { selection: { organization_id: null, collection_id: null, personal: true } }
    ])
  )
})

it('labels Hermes destinations separately and explains an empty workspace', async () => {
  const base = respond
  respond = async (method, params) => (method === 'projects.list' ? { projects: [] } : base(method, params))
  mount('sources')
  expect(await screen.findByText('No Hermes projects yet. Add a project in Workspace.')).toBeTruthy()
  expect(screen.getByText('Hermes project')).toBeTruthy()
  expect((screen.getByRole('combobox', { name: 'Hermes project' }) as HTMLButtonElement).disabled).toBe(true)
  expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(true)
  expect((screen.getByRole('combobox', { name: 'Bitwarden vault' }) as HTMLButtonElement).disabled).toBe(false)
  expect((screen.getByRole('button', { name: 'Sync metadata' }) as HTMLButtonElement).disabled).toBe(false)
})

it('confirms source clearing and warns that all Hermes project grants will be cleared', async () => {
  mount('sources')
  await screen.findByText('Deployment key')
  await chooseSource('Choose a Bitwarden vault')
  fireEvent.click(screen.getByRole('button', { name: 'Apply source' }))
  expect(
    await screen.findByText(
      'Changing the Bitwarden source clears all staged grants for every Hermes project. Apply this source?'
    )
  ).toBeTruthy()
  expect(request.mock.calls.some(call => call[2] === 'vault.bitwarden.sync')).toBe(false)
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(request.mock.calls.some(call => call[2] === 'vault.bitwarden.sync')).toBe(false)
  fireEvent.click(screen.getByRole('button', { name: 'Apply source' }))
  await screen.findByRole('dialog')
  fireEvent.click(screen.getAllByRole('button', { name: 'Apply source' }).at(-1)!)
  await waitFor(() =>
    expect(request.mock.calls.filter(call => call[2] === 'vault.bitwarden.sync').map(call => call[3])).toEqual([
      { selection: null }
    ])
  )
})

it('does not reuse a late grant list when a source is selected again', async () => {
  const base = respond
  let current = selection
  let finish!: (value: unknown) => void
  let first = true

  const pending = new Promise(resolve => {
    finish = resolve
  })

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.sync') {
      current = params.selection as typeof selection

      return { ...metadata, selection: current }
    }

    if (method === 'vault.bitwarden.items') {
      return { ...metadata, selection: current }
    }

    if (method === 'vault.project_access.list' && first) {
      first = false

      return pending
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  await waitFor(() => expect(request.mock.calls.some(call => call[2] === 'vault.project_access.list')).toBe(true))

  for (const name of ['Other organization', 'Company']) {
    await chooseSource(name)
    fireEvent.click(screen.getByRole('button', { name: 'Apply source' }))
    await screen.findByRole('dialog')
    fireEvent.click(screen.getAllByRole('button', { name: 'Apply source' }).at(-1)!)
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  }

  await act(async () => {
    finish({ item_ids: ['item-1'] })
    await pending
  })
  await waitFor(() => expect(client.isFetching()).toBe(0))
  expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('false')
})

it('does not ask to apply an unchanged source when wire field order differs', async () => {
  const base = respond
  respond = async (method, params) =>
    method === 'vault.bitwarden.items'
      ? { ...metadata, selection: { personal: false, collection_id: null, organization_id: 'org-1' } }
      : base(method, params)
  mount('sources')
  await screen.findByText('Deployment key')
  await chooseSource('Other organization')
  await chooseSource('Company')
  expect((screen.getByRole('button', { name: 'Apply source' }) as HTMLButtonElement).disabled).toBe(true)
})

it('filters item names without changing staged grants or fetching secret values', async () => {
  const base = respond
  respond = async (method, params) =>
    method === 'vault.bitwarden.items'
      ? { ...metadata, items: [...metadata.items, { id: 'item-2', label: 'Staging database', kind: 'secure_note' }] }
      : base(method, params)
  mount('sources')
  expect(await screen.findByText('Deployment key')).toBeTruthy()
  expect(screen.getByText('Staging database')).toBeTruthy()
  fireEvent.change(screen.getByRole('textbox', { name: 'Search Bitwarden items' }), { target: { value: 'DATABASE' } })
  expect(screen.queryByText('Deployment key')).toBeNull()
  expect(screen.getByText('Staging database')).toBeTruthy()
  expect(request.mock.calls.some(call => call[2] === 'vault.project_access.set')).toBe(false)
})

it('adds metadata controls only under Bitwarden without removing existing managers or saved credentials', async () => {
  mount()
  expect(await screen.findByRole('button', { name: 'Sync metadata' })).toBeTruthy()
  expect(screen.getByText('1Password')).toBeTruthy()
  expect(screen.getByRole('button', { name: 'Add' })).toBeTruthy()
})

it('loads owner metadata and requires an explicit unarchived project before staging access', async () => {
  mount('sources')
  expect(await screen.findByText('Deployment key')).toBeTruthy()
  expect(screen.getByText('1Password')).toBeTruthy()
  expect(screen.queryByRole('button', { name: 'Add' })).toBeNull()
  expect(
    screen.getByText(
      /Grants support local diagnostics and separately enabled secret commands\. Browser login access is separate\. Secret values are not shown here\./
    )
  ).toBeTruthy()
  expect(request).toHaveBeenCalledWith(
    'owner-device',
    'research',
    'projects.list',
    { profile: 'research' },
    undefined,
    undefined,
    { spawnPriority: 'foreground' }
  )
  expect(request).toHaveBeenCalledWith('owner-device', 'research', 'vault.bitwarden.items', {}, undefined, undefined, {
    spawnPriority: 'foreground'
  })
  expect(request.mock.calls.some(c => c[2] === 'vault.project_access.list')).toBe(false)
  expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(true)
  fireEvent.keyDown(screen.getByRole('combobox', { name: 'Hermes project' }), { key: 'ArrowDown' })
  expect(await screen.findByRole('option', { name: 'Research' })).toBeTruthy()
  expect(screen.queryByRole('option', { name: 'Archived' })).toBeNull()
  fireEvent.click(screen.getByRole('option', { name: 'Research' }))
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(false)
  )
  fireEvent.click(screen.getByRole('switch', { name: 'Deployment key' }))
  await waitFor(() =>
    expect(request).toHaveBeenCalledWith(
      'owner-device',
      'research',
      'vault.project_access.set',
      { project_id: 'p_one', item_id: 'item-1', enabled: true },
      undefined,
      undefined,
      { spawnPriority: 'foreground' }
    )
  )
  await waitFor(() =>
    expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('true')
  )
  fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
  await waitFor(() =>
    expect(request).toHaveBeenCalledWith('owner-device', 'research', 'vault.bitwarden.sync', {}, undefined, undefined, {
      spawnPriority: 'foreground'
    })
  )
})

it('isolates an older backend and offers fixed safe recovery copy without exposing errors', async () => {
  const base = respond
  let unavailable = true

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.items' && unavailable) {
      throw Object.assign(new Error('private-token unknown method'), { code: -32601 })
    }

    return base(method, params)
  }

  mount('sources')
  expect(await screen.findByText('Update the connected backend to manage Bitwarden project access.')).toBeTruthy()
  expect(screen.queryByText(/private-token/)).toBeNull()
  expect(screen.getByText('1Password')).toBeTruthy()
  expect(screen.getByRole('switch', { name: 'Bitwarden' })).toBeTruthy()
  expect((screen.getByRole('button', { name: 'Sync metadata' }) as HTMLButtonElement).disabled).toBe(true)
  unavailable = false
  fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
  expect(await screen.findByText('Deployment key')).toBeTruthy()
})

it.each([
  'vault.bitwarden.items',
  'vault.bitwarden.sync',
  'projects.list',
  'vault.project_access.list',
  'vault.project_access.set'
])('recovers safely from a transient %s failure', async failingMethod => {
  const base = respond
  let failing = true

  respond = async (method, params) => {
    if (method === failingMethod && failing) {
      throw new Error('private-secret-value')
    }

    return base(method, params)
  }

  mount('sources')
  await screen.findByRole('button', { name: 'Sync metadata' })

  if (failingMethod.includes('project_access')) {
    await chooseProject()
  }

  if (failingMethod.endsWith('.set')) {
    const toggle = await screen.findByRole('switch', { name: 'Deployment key' })
    await waitFor(() => expect((toggle as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(toggle)
  }

  if (failingMethod.endsWith('.sync')) {
    fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
  }

  expect(await screen.findByText('Could not update Bitwarden project access. Try again.')).toBeTruthy()
  expect(screen.queryByText(/private-secret-value/)).toBeNull()
  failing = false
  fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
  await waitFor(() => expect(screen.queryByText('Could not update Bitwarden project access. Try again.')).toBeNull())

  if (failingMethod.endsWith('.set')) {
    await waitFor(() =>
      expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('true')
    )
  }
})

it.each(['vault.bitwarden.items', 'vault.bitwarden.sync', 'vault.project_access.list'])(
  'shows progress while %s is pending',
  async pendingMethod => {
    const base = respond
    let finish!: (value: unknown) => void

    const pending = new Promise(resolve => {
      finish = resolve
    })

    respond = async (method, params) => (method === pendingMethod ? pending : base(method, params))
    mount('sources')
    await screen.findByRole('button', { name: 'Sync metadata' })

    if (pendingMethod.endsWith('.sync')) {
      fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
    }

    if (pendingMethod.includes('project_access')) {
      await chooseProject()
    }

    expect(await screen.findByRole('status', { name: 'Hermes project' })).toBeTruthy()
    await act(async () => {
      finish(pendingMethod.includes('project_access') ? { item_ids: [] } : metadata)
      await pending
    })
    await waitFor(() => expect(screen.queryByRole('status', { name: 'Hermes project' })).toBeNull())
  }
)

it('paints a grant immediately and rolls back with a safe error on rejection', async () => {
  const base = respond
  let reject!: (error: Error) => void
  respond = async (method, params) =>
    method === 'vault.project_access.set'
      ? new Promise((_resolve, fail) => {
          reject = fail
        })
      : base(method, params)
  mount('sources')
  await chooseProject()
  const toggle = await screen.findByRole('switch', { name: 'Deployment key' })
  await waitFor(() => expect((toggle as HTMLButtonElement).disabled).toBe(false))
  fireEvent.click(toggle)
  expect(toggle.getAttribute('aria-checked')).toBe('true')
  await waitFor(() => expect(reject).toBeTypeOf('function'))
  await act(async () => reject(new Error('private-secret-value')))
  await screen.findByText('Could not update Bitwarden project access. Try again.')
  expect(toggle.getAttribute('aria-checked')).toBe('false')
})

it('does not replace newly synced metadata with a late cached read', async () => {
  const base = respond
  let finish!: (value: unknown) => void

  const pending = new Promise(resolve => {
    finish = resolve
  })

  respond = async (method, params) => (method === 'vault.bitwarden.items' ? pending : base(method, params))
  mount('sources')
  fireEvent.click(await screen.findByRole('button', { name: 'Sync metadata' }))
  await screen.findByText('Deployment key')
  await act(async () => {
    finish({ identity: 'old-account', items: [{ id: 'old', label: 'Old cached entry', kind: 'login' }] })
    await pending
  })
  await waitFor(() => expect(client.isFetching({ queryKey: ['bitwarden-metadata'] })).toBe(0))
  expect(screen.queryByText('Old cached entry')).toBeNull()
  expect(screen.getByText('Deployment key')).toBeTruthy()
})

it.each(['installed', 'enabled', 'unlocked'] as const)('disables sync when Bitwarden is not %s', async flag => {
  sources = [{ ...source, [flag]: false }, sources[1]]
  mount('sources')
  const sync = await screen.findByRole('button', { name: 'Sync metadata' })
  expect((sync as HTMLButtonElement).disabled).toBe(true)
  fireEvent.click(sync)
  expect(request.mock.calls.some(call => call[2] === 'vault.bitwarden.sync')).toBe(false)
})

it('does not mount project metadata for 1Password or on Saved credentials', async () => {
  sources = [sources[1]]
  const view = mount('sources')
  await screen.findByText('1Password')
  expect(screen.queryByRole('button', { name: 'Sync metadata' })).toBeNull()
  view.unmount()
  sources = [source]
  mount('credentials')
  await screen.findByRole('button', { name: 'Add' })
  expect(screen.queryByRole('button', { name: 'Sync metadata' })).toBeNull()
  expect(request.mock.calls.some(call => call[2] === 'vault.bitwarden.items')).toBe(false)
})

it('accepts a null cached identity and waits for sync before querying grants', async () => {
  const base = respond
  let synced = false

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.sync') {
      synced = true

      return metadata
    }

    if (method === 'vault.bitwarden.items' && !synced) {
      return { ...metadata, identity: null }
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(true)
  expect(request.mock.calls.some(call => call[2] === 'vault.project_access.list')).toBe(false)
  fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(false)
  )
})

it('does not bypass the unlock requirement by retrying a failed sync', async () => {
  const base = respond

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.sync') {
      throw new Error('private-secret-value')
    }

    if (method === 'vault.lock') {
      sources = [{ ...source, unlocked: false }, sources[1]]
    }

    return base(method, params)
  }

  mount('sources')
  fireEvent.click(await screen.findByRole('button', { name: 'Sync metadata' }))
  await screen.findByText('Could not update Bitwarden project access. Try again.')
  fireEvent.click(screen.getAllByRole('button', { name: 'Lock' })[0])
  await screen.findByRole('button', { name: 'Unlock' })
  expect((screen.getByRole('button', { name: 'Retry' }) as HTMLButtonElement).disabled).toBe(true)
})

it.each(['vault.bitwarden.sync', 'vault.project_access.set'])(
  'refreshes revoked metadata after a failed %s request',
  async failingMethod => {
    const base = respond
    let revoked = false

    respond = async (method, params) => {
      if (method === failingMethod) {
        revoked = true
        throw new Error('account changed')
      }

      if (method === 'vault.bitwarden.items' && revoked) {
        return { ...metadata, identity: null, items: [] }
      }

      return base(method, params)
    }

    mount('sources')
    await screen.findByText('Deployment key')

    if (failingMethod.endsWith('.set')) {
      await chooseProject()
      await waitFor(() =>
        expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(false)
      )
      fireEvent.click(screen.getByRole('switch', { name: 'Deployment key' }))
    } else {
      fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
    }

    await waitFor(() => expect(screen.queryByText('Deployment key')).toBeNull())
    expect(await screen.findByText('No cached items. Unlock Bitwarden and sync metadata to get started.')).toBeTruthy()
  }
)

it('refreshes same-account grants after sync even when the query cache is fresh', async () => {
  client.setDefaultOptions({ queries: { retry: false, staleTime: 60_000 } })
  const base = respond
  let granted = true

  respond = async (method, params) => {
    if (method === 'vault.project_access.list') {
      return { item_ids: granted ? ['item-1'] : [] }
    }

    if (method === 'vault.bitwarden.sync') {
      granted = false

      return metadata
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  await waitFor(() =>
    expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('true')
  )
  fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
  await waitFor(() =>
    expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('false')
  )
})

it('refreshes metadata when a grant list detects an account change', async () => {
  const base = respond
  let revoked = false

  respond = async (method, params) => {
    if (method === 'vault.project_access.list') {
      revoked = true

      return { item_ids: [] }
    }

    if (method === 'vault.bitwarden.items' && revoked) {
      return { ...metadata, identity: null, items: [] }
    }

    return base(method, params)
  }

  mount('sources')
  await screen.findByText('Deployment key')
  await chooseProject()
  await waitFor(() => expect(screen.queryByText('Deployment key')).toBeNull())
})

it.each(['connection', 'profile'])(
  'isolates late metadata and resets project selection after an owner %s switch',
  async change => {
    const base = respond
    let finish!: (value: unknown) => void

    const pending = new Promise(resolve => {
      finish = resolve
    })

    request.mockImplementation((connection, profile, method, params) => {
      if (method === 'vault.bitwarden.items') {
        return connection === 'owner-device' && profile === 'research'
          ? pending
          : Promise.resolve({ ...metadata, items: [{ id: 'new', label: 'New owner entry', kind: 'secret' }] })
      }

      return base(method, params)
    })
    mount('sources')
    await chooseProject()
    act(() => {
      if (change === 'connection') {
        $connection.set({ connectionId: 'other-device', mode: 'local' } as never)
      } else {
        $activeGatewayProfile.set('other-profile')
      }
    })
    await screen.findByText('New owner entry')
    expect(screen.getByRole('combobox', { name: 'Hermes project' }).textContent).toContain('Choose a project')
    await act(async () => {
      finish(metadata)
      await pending
    })
    await waitFor(() => expect(client.isFetching()).toBe(0))
    expect(screen.queryByText('Deployment key')).toBeNull()
    expect(screen.getByText('New owner entry')).toBeTruthy()
    expect(request).toHaveBeenCalledWith(
      change === 'connection' ? 'other-device' : 'owner-device',
      change === 'profile' ? 'other-profile' : 'research',
      'projects.list',
      { profile: change === 'profile' ? 'other-profile' : 'research' },
      undefined,
      undefined,
      { spawnPriority: 'foreground' }
    )
  }
)

it('does not apply a late grant write to a newly selected project', async () => {
  const base = respond
  let finish!: (value: unknown) => void

  const pending = new Promise(resolve => {
    finish = resolve
  })

  respond = async (method, params) => {
    if (method === 'projects.list') {
      return {
        projects: [
          { id: 'p_one', name: 'Research', archived: false },
          { id: 'p_two', name: 'Other project', archived: false }
        ],
        active_id: 'p_one'
      }
    }

    if (method === 'vault.project_access.set') {
      return pending
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(false)
  )
  fireEvent.click(screen.getByRole('switch', { name: 'Deployment key' }))
  await waitFor(() => expect(request.mock.calls.some(call => call[2] === 'vault.project_access.set')).toBe(true))
  await chooseProject('Other project')
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(false)
  )
  await act(async () => {
    finish({ item_ids: ['item-1'] })
    await pending
  })
  await waitFor(() => expect(client.isMutating()).toBe(0))
  expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('false')
  expect(request.mock.calls.filter(call => call[2] === 'vault.project_access.set').map(call => call[3])).toEqual([
    { project_id: 'p_one', item_id: 'item-1', enabled: true }
  ])
})

it('does not reuse grants across Bitwarden account identities', async () => {
  const base = respond
  let synced = false
  let finish!: (value: unknown) => void

  const pending = new Promise(resolve => {
    finish = resolve
  })

  respond = async (method, params) => {
    if (method === 'vault.bitwarden.sync') {
      synced = true

      return { ...metadata, identity: 'account-2' }
    }

    if (method === 'vault.project_access.list') {
      return synced ? pending : { item_ids: ['item-1'] }
    }

    return base(method, params)
  }

  mount('sources')
  await chooseProject()
  await waitFor(() =>
    expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('true')
  )
  fireEvent.click(screen.getByRole('button', { name: 'Sync metadata' }))
  await waitFor(() =>
    expect(request.mock.calls.filter(call => call[2] === 'vault.project_access.list')).toHaveLength(2)
  )
  expect(screen.getByRole('switch', { name: 'Deployment key' }).getAttribute('aria-checked')).toBe('false')
  expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(true)
  await act(async () => {
    finish({ item_ids: [] })
    await pending
  })
  await waitFor(() =>
    expect((screen.getByRole('switch', { name: 'Deployment key' }) as HTMLButtonElement).disabled).toBe(false)
  )
})
