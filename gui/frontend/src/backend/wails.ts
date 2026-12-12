import type { Backend } from './types'

const notLinked = () => Promise.reject(new Error('The Go side is not linked yet'))

export const wailsBackend: Backend = {
  interfaces: notLinked,
  platform: () => Promise.resolve('linux'),
  start: notLinked,
  stop: notLinked,
  onEvent: () => () => {},
  onAlert: () => () => {},
  onStatus: () => () => {},
}
