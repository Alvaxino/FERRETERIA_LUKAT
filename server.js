// API + servidor de paginas. Cada empleado entra con SU usuario de SQL Server,
// asi los roles, DENY, RLS y auditoria de la base se aplican tambien en la web.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const sql = require('mssql');
const cfg = require('./config.json');

const sesiones = new Map();               // token -> { pool, usuario, rol, uso }
const MINUTOS_INACTIVO = 20;
const PAGINAS = {
  '/': ['index.html', 'text/html'],
  '/app.js': ['app.js', 'text/javascript'],
  '/estilo.css': ['estilo.css', 'text/css']
};

function responder(res, estado, datos, tipo = 'application/json', extra = {}) {
  res.writeHead(estado, {
    'Content-Type': tipo + '; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'self'",
    ...extra
  });
  res.end(tipo === 'application/json' ? JSON.stringify(datos) : datos);
}

function leerCuerpo(req) {
  return new Promise((ok, mal) => {
    let t = '';
    req.on('data', c => { t += c; if (t.length > 20000) req.destroy(); });
    req.on('end', () => { try { ok(JSON.parse(t || '{}')); } catch { mal(new Error('Datos no validos')); } });
    req.on('error', mal);
  });
}

function sesionDe(req) {
  const m = /(?:^|; )sesion=([a-f0-9]{64})/.exec(req.headers.cookie || '');
  const s = m && sesiones.get(m[1]);
  if (s) { s.uso = Date.now(); s.token = m[1]; }
  return s;
}

function cerrar(token) {
  const s = sesiones.get(token);
  if (s) { sesiones.delete(token); s.pool.close().catch(() => {}); }
}

setInterval(() => {
  for (const [t, s] of sesiones)
    if (Date.now() - s.uso > MINUTOS_INACTIVO * 60000) cerrar(t);
}, 60000).unref();

async function login(req, res) {
  const { usuario, clave } = await leerCuerpo(req);
  // Solo cuentas de empleados (u_...), nunca sa
  if (typeof usuario !== 'string' || typeof clave !== 'string' || !/^u_\w+$/.test(usuario))
    return responder(res, 401, { error: 'Usuario o contraseña incorrectos.' });

  const pool = new sql.ConnectionPool({
    user: usuario, password: clave,
    server: cfg.servidorBD, port: cfg.puertoBD, database: cfg.baseDatos,
    options: { encrypt: true, trustServerCertificate: true, appName: 'Web LUKAT' },
    pool: { max: 4, min: 0 }
  });
  try {
    await pool.connect();
    const r = await pool.request().query(`SELECT CASE
        WHEN IS_ROLEMEMBER('rol_administrador') = 1 THEN 'administrador'
        WHEN IS_ROLEMEMBER('rol_cajero') = 1        THEN 'cajero'
        WHEN IS_ROLEMEMBER('rol_almacenero') = 1    THEN 'almacenero'
        ELSE 'auditor' END AS rol`);
    const token = crypto.randomBytes(32).toString('hex');
    const rol = r.recordset[0].rol;
    sesiones.set(token, { pool, usuario, rol, uso: Date.now() });
    responder(res, 200, { usuario, rol }, 'application/json',
      { 'Set-Cookie': `sesion=${token}; HttpOnly; SameSite=Strict; Path=/` });
  } catch (e) {
    pool.close().catch(() => {});
    console.error('Inicio de sesion:', e.code || '', e.message);
    const malClave = e.code === 'ELOGIN';
    responder(res, malClave ? 401 : 503, {
      error: malClave ? 'Usuario o contraseña incorrectos.'
                      : 'No se pudo conectar con SQL Server. Revisa la ventana del servidor.'
    });
  }
}

const rutas = {
  'GET /api/yo': async (s) => ({ usuario: s.usuario, rol: s.rol }),

  'GET /api/productos': async (s) => (await s.pool.request().query(
    `SELECT id_producto, codigo, nombre, categoria, marca, precio_venta, stock
     FROM catalogo.vw_CatalogoVenta ORDER BY nombre`)).recordset,

  // Solo administrador: todos los productos, también los desactivados
  'GET /api/productos-admin': async (s) => (await s.pool.request().query(
    `SELECT id_producto, codigo, nombre, id_categoria, id_marca, unidad_medida,
            precio_compra, precio_venta, stock_minimo, estado
     FROM catalogo.Producto ORDER BY codigo`)).recordset,

  'POST /api/productos/editar': async (s, req) => {
    const p = await leerCuerpo(req);
    if (!entero(p.id_producto) || !texto(p.nombre) || !entero(p.id_categoria) || !entero(p.id_marca))
      throw aviso('Completa nombre, categoría y marca.');
    if (!(p.precio_compra > 0) || !(p.precio_venta >= p.precio_compra))
      throw aviso('El precio de venta no puede ser menor que el de compra.');
    if (!Number.isInteger(p.stock_minimo) || p.stock_minimo < 0)
      throw aviso('El stock mínimo debe ser 0 o más.');
    await s.pool.request()
      .input('id_producto', sql.Int, p.id_producto)
      .input('nombre', sql.VarChar(120), p.nombre.trim())
      .input('id_categoria', sql.Int, p.id_categoria)
      .input('id_marca', sql.Int, p.id_marca)
      .input('unidad_medida', sql.VarChar(10), String(p.unidad_medida))
      .input('precio_compra', sql.Decimal(10, 2), p.precio_compra)
      .input('precio_venta', sql.Decimal(10, 2), p.precio_venta)
      .input('stock_minimo', sql.Int, p.stock_minimo)
      .execute('catalogo.sp_EditarProducto');
    return { ok: true };
  },

  'POST /api/productos/estado': async (s, req) => {
    const { id_producto, activo } = await leerCuerpo(req);
    if (!entero(id_producto) || typeof activo !== 'boolean') throw aviso('Elige un producto.');
    await s.pool.request()
      .input('id_producto', sql.Int, id_producto)
      .input('estado', sql.Bit, activo)
      .execute('catalogo.sp_CambiarEstadoProducto');
    return { ok: true };
  },

  'GET /api/listas-producto': async (s) => ({
    categorias: (await s.pool.request().query(
      'SELECT id_categoria, nombre FROM catalogo.Categoria ORDER BY nombre')).recordset,
    marcas: (await s.pool.request().query(
      'SELECT id_marca, nombre FROM catalogo.Marca ORDER BY nombre')).recordset
  }),

  'POST /api/productos': async (s, req) => {
    const p = await leerCuerpo(req);
    if (!texto(p.codigo) || !texto(p.nombre) || !entero(p.id_categoria) || !entero(p.id_marca))
      throw aviso('Completa código, nombre, categoría y marca.');
    if (!(p.precio_compra > 0) || !(p.precio_venta >= p.precio_compra))
      throw aviso('El precio de venta no puede ser menor que el de compra.');
    if (!Number.isInteger(p.stock_minimo) || p.stock_minimo < 0)
      throw aviso('El stock mínimo debe ser 0 o más.');
    await s.pool.request()
      .input('codigo', sql.VarChar(15), p.codigo.trim().toUpperCase())
      .input('nombre', sql.VarChar(120), p.nombre.trim())
      .input('id_categoria', sql.Int, p.id_categoria)
      .input('id_marca', sql.Int, p.id_marca)
      .input('unidad_medida', sql.VarChar(10), String(p.unidad_medida))
      .input('precio_compra', sql.Decimal(10, 2), p.precio_compra)
      .input('precio_venta', sql.Decimal(10, 2), p.precio_venta)
      .input('stock_minimo', sql.Int, p.stock_minimo)
      .execute('catalogo.sp_RegistrarProducto');
    return { ok: true };
  },

  'GET /api/ventas': async (s) => (await s.pool.request().query(
    `SELECT TOP 20 id_venta, fecha, vendedor, cliente, producto, cantidad, importe, estado
     FROM ventas.vw_VentasDetalladas ORDER BY id_venta DESC`)).recordset,

  'POST /api/ventas': async (s, req) => {
    const { items, id_cliente, comprobante } = await leerCuerpo(req);
    if (!Array.isArray(items) || !items.length ||
        !items.every(i => i && entero(i.id_producto) && entero(i.cantidad)))
      throw aviso('Agrega al menos un producto con cantidad válida.');
    const r = await s.pool.request()
      .input('id_cliente', sql.Int, entero(id_cliente) ? id_cliente : null)
      .input('tipo_comprobante', sql.Char(1), comprobante === 'F' ? 'F' : 'B')
      .input('items', sql.NVarChar(sql.MAX), JSON.stringify(items))
      .execute('ventas.sp_RegistrarVenta');
    return r.recordset[0];
  },

  'POST /api/anular': async (s, req) => {
    const { id_venta, motivo } = await leerCuerpo(req);
    if (!entero(id_venta) || !texto(motivo)) throw aviso('Indica la venta y el motivo.');
    const r = await s.pool.request()
      .input('id_venta', sql.Int, id_venta)
      .input('motivo', sql.VarChar(150), motivo.trim())
      .execute('ventas.sp_AnularVenta');
    return r.recordset[0];
  },

  // Si el rol no tiene UNMASK, SQL Server devuelve estos datos enmascarados
  'GET /api/clientes': async (s) => (await s.pool.request().query(
    `SELECT id_cliente, tipo_documento, nro_documento, nombre, telefono, correo
     FROM ventas.Cliente ORDER BY nombre`)).recordset,

  'POST /api/clientes': async (s, req) => {
    const c = await leerCuerpo(req);
    const doc = String(c.nro_documento || '').trim();
    const largo = { DNI: 8, RUC: 11 }[c.tipo_documento];
    if (!largo || !new RegExp(`^\\d{${largo}}$`).test(doc))
      throw aviso('El DNI debe tener 8 dígitos y el RUC 11.');
    if (!texto(c.nombre)) throw aviso('Escribe el nombre del cliente.');
    const opcional = v => texto(v) ? v.trim() : null;
    await s.pool.request()
      .input('tipo_documento', sql.Char(3), c.tipo_documento)
      .input('nro_documento', sql.VarChar(11), doc)
      .input('nombre', sql.VarChar(120), c.nombre.trim())
      .input('telefono', sql.VarChar(15), opcional(c.telefono))
      .input('correo', sql.VarChar(100), opcional(c.correo))
      .input('direccion', sql.VarChar(150), opcional(c.direccion))
      .execute('ventas.sp_RegistrarCliente');
    return { ok: true };
  },

  'POST /api/clientes/eliminar': async (s, req) => {
    const { id_cliente } = await leerCuerpo(req);
    if (!entero(id_cliente)) throw aviso('Elige un cliente.');
    await s.pool.request().input('id_cliente', sql.Int, id_cliente)
      .execute('ventas.sp_EliminarCliente');
    return { ok: true };
  },

  'GET /api/almacen': async (s) => ({
    proveedores: (await s.pool.request().query(
      'SELECT id_proveedor, razon_social FROM almacen.Proveedor ORDER BY razon_social')).recordset,
    stockBajo: (await s.pool.request().query(
      'SELECT codigo, nombre, stock, stock_minimo, cantidad_sugerida FROM almacen.vw_StockBajo ORDER BY stock')).recordset
  }),

  // Reporte de ventas por mes o semana (solo ventas EMITIDAS, sin las anuladas)
  'GET /api/reporte': async (s, req) => {
    if (s.rol !== 'administrador') throw aviso('Solo el administrador ve los reportes.');
    const por = new URL(req.url, 'http://localhost').searchParams.get('por');
    // La semana empieza en lunes (1/1/1900 fue lunes)
    const inicio = por === 'semana'
      ? "CONVERT(char(10), DATEADD(day, DATEDIFF(day, '19000101', v.fecha) / 7 * 7, '19000101'), 23)"
      : "CONVERT(char(10), DATEFROMPARTS(YEAR(v.fecha), MONTH(v.fecha), 1), 23)";
    const periodos = (await s.pool.request().query(
      `SELECT ${inicio} AS inicio, COUNT(*) AS ventas, SUM(v.total) AS total
       FROM ventas.Venta v WHERE v.estado = 'EMITIDA'
       GROUP BY ${inicio} ORDER BY inicio DESC`)).recordset;
    const productos = (await s.pool.request().query(
      `SELECT ${inicio} AS inicio, p.nombre AS producto,
              SUM(d.cantidad) AS cantidad, SUM(d.importe) AS importe
       FROM ventas.Venta v
       JOIN ventas.DetalleVenta d ON d.id_venta = v.id_venta
       JOIN catalogo.Producto p ON p.id_producto = d.id_producto
       WHERE v.estado = 'EMITIDA'
       GROUP BY ${inicio}, p.nombre ORDER BY inicio DESC, cantidad DESC`)).recordset;
    return { periodos, productos };
  },

  'GET /api/kardex': async (s, req) => {
    const id = Number(new URL(req.url, 'http://localhost').searchParams.get('id'));
    if (!entero(id)) throw aviso('Elige un producto.');
    return (await s.pool.request().input('id', sql.Int, id).query(
      `SELECT TOP 30 fecha, tipo, cantidad, stock_resultante, referencia, usuario
       FROM almacen.fn_KardexProducto(@id) ORDER BY fecha DESC`)).recordset;
  },

  'POST /api/compras': async (s, req) => {
    const { id_proveedor, nro_guia, id_producto, cantidad, costo } = await leerCuerpo(req);
    if (!entero(id_proveedor) || !texto(nro_guia) || !entero(id_producto) || !entero(cantidad) || !(costo > 0))
      throw aviso('Completa proveedor, guía, producto, cantidad y costo.');
    const r = await s.pool.request()
      .input('id_proveedor', sql.Int, id_proveedor)
      .input('nro_guia', sql.VarChar(20), nro_guia.trim())
      .input('items', sql.NVarChar(sql.MAX), JSON.stringify([{ id_producto, cantidad, costo }]))
      .execute('almacen.sp_RegistrarCompra');
    return r.recordset[0];
  },

  'POST /api/ajustes': async (s, req) => {
    const { id_producto, stock_fisico, motivo } = await leerCuerpo(req);
    if (!entero(id_producto) || !Number.isInteger(stock_fisico) || stock_fisico < 0 || !texto(motivo))
      throw aviso('Completa producto, stock contado y motivo.');
    const r = await s.pool.request()
      .input('id_producto', sql.Int, id_producto)
      .input('stock_fisico', sql.Int, stock_fisico)
      .input('motivo', sql.VarChar(40), motivo.trim())
      .execute('almacen.sp_AjustarInventario');
    return r.recordset[0];
  }
};

const entero = v => Number.isInteger(v) && v > 0;
const texto = v => typeof v === 'string' && v.trim() !== '';
const aviso = m => Object.assign(new Error(m), { number: 50000 });

async function catalogo(s, res, formato) {
  const r = await s.pool.request().input('formato', sql.VarChar(4), formato)
    .execute('catalogo.sp_CatalogoIntercambio');
  responder(res, 200, r.recordset[0].documento || '',
    formato === 'XML' ? 'application/xml' : 'text/plain');
}

const servidor = http.createServer(async (req, res) => {
  try {
    // Solo se atiende a esta misma computadora
    if (!/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(req.headers.host || ''))
      return responder(res, 403, { error: 'Acceso no permitido.' });

    const ruta = req.url.split('?')[0];
    if (req.method === 'GET' && PAGINAS[ruta]) {
      const [archivo, tipo] = PAGINAS[ruta];
      return responder(res, 200, fs.readFileSync(path.join(__dirname, 'public', archivo)), tipo);
    }
    if (req.method === 'POST' && !(req.headers['content-type'] || '').startsWith('application/json'))
      return responder(res, 415, { error: 'Formato no admitido.' });
    if (req.method === 'POST' && ruta === '/api/login') return await login(req, res);

    const s = sesionDe(req);
    if (!s) return responder(res, 401, { error: 'Inicia sesión.' });

    if (req.method === 'POST' && ruta === '/api/salir') {
      cerrar(s.token);
      return responder(res, 200, {}, 'application/json', { 'Set-Cookie': 'sesion=; Max-Age=0; Path=/' });
    }
    if (req.method === 'GET' && ruta === '/api/catalogo.xml') return await catalogo(s, res, 'XML');
    if (req.method === 'GET' && ruta === '/api/catalogo.json') return await catalogo(s, res, 'JSON');

    const accion = rutas[`${req.method} ${ruta}`];
    if (!accion) return responder(res, 404, { error: 'No existe.' });
    responder(res, 200, await accion(s, req));
  } catch (e) {
    console.error(e.number || '', e.message);
    if (e.number === 229 || e.number === 230)
      return responder(res, 403, { error: 'Tu rol no tiene permiso para esta operación.' });
    if (e.number === 547 || e.number === 2627 || e.number === 2601)
      return responder(res, 400, { error: 'La base rechazó los datos: revisa que no estén repetidos y que cumplan las reglas.' });
    // Errores 50000+ son los mensajes de tus procedimientos
    responder(res, e.number >= 50000 ? 400 : 500,
      { error: e.number >= 50000 ? e.message : 'Ocurrió un error. Revisa la ventana del servidor.' });
  }
});

servidor.listen(cfg.puertoWeb, '127.0.0.1', () =>
  console.log(`Ferretería LUKAT lista en http://localhost:${cfg.puertoWeb}`));
