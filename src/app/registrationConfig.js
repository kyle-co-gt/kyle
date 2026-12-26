import { PROFILE_TYPES } from '../services/commercialProfiles.js'

const route = () => window.location.pathname || '/'
const registrationType = () => ({pod:'POD',mayoreo:'MAY',dropshipping:'DRP'})[route().split('/')[2]]
const slugByType = {POD:'pod',MAY:'mayoreo',DRP:'dropshipping'}
const isPublicRoute = (path) => ['/', '/clientes', '/modalidades', '/login', '/recuperar', '/verificar'].includes(path) || /^\/registro\/(pod|mayoreo|dropshipping)$/.test(path)
const profileLabels = { POD: 'Print on Demand', MAY: 'Mayoreo', DRP: 'Dropshipping' }
const profileDescriptions = { POD: 'Crea productos para tu marca.', MAY: 'Compra prendas por volumen.', DRP: 'Comercializa productos del catálogo KYLE.' }
const profileIcons = { POD: 'fa-shirt', MAY: 'fa-boxes-stacked', DRP: 'fa-truck-fast' }
const profileFields = {
  POD: [['businessName','Nombre de tu marca'], ['businessType','Tipo de negocio'], ['socialLink','Red social o sitio web (opcional)'], ['productDescription','¿Qué productos deseas crear?']],
  MAY: [['businessName','Nombre comercial'], ['buyerType','Tipo de comprador'], ['productInterest','Productos de interés'], ['estimatedVolume','Volumen estimado de compra']],
  DRP: [['businessName','Nombre comercial'], ['salesChannel','Canal de venta'], ['experience','Experiencia comercial (opcional)'], ['categoryInterest','Categorías de interés']],
}
const optionalFields = new Set(['socialLink','experience'])

export { registrationType, slugByType, isPublicRoute, profileLabels, profileDescriptions, profileIcons, profileFields, optionalFields }
