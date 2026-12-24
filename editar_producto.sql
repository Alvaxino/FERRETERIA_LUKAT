/* Editar y desactivar productos desde la web.
   Ejecutar UNA vez en SSMS (F5). */
USE BD_FerreteriaLUKAT;
GO

CREATE OR ALTER PROCEDURE catalogo.sp_EditarProducto
    @id_producto   INT,
    @nombre        VARCHAR(120),
    @id_categoria  INT,
    @id_marca      INT,
    @unidad_medida VARCHAR(10),
    @precio_compra DECIMAL(10,2),
    @precio_venta  DECIMAL(10,2),
    @stock_minimo  INT
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM catalogo.Producto WHERE id_producto = @id_producto)
        THROW 50011, 'El producto no existe.', 1;

    -- El stock no se edita aqui: solo cambia con ingresos, ventas y ajustes.
    UPDATE catalogo.Producto
    SET nombre = @nombre, id_categoria = @id_categoria, id_marca = @id_marca,
        unidad_medida = @unidad_medida, precio_compra = @precio_compra,
        precio_venta = @precio_venta, stock_minimo = @stock_minimo
    WHERE id_producto = @id_producto;
END;
GO

CREATE OR ALTER PROCEDURE catalogo.sp_CambiarEstadoProducto
    @id_producto INT,
    @estado      BIT
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM catalogo.Producto WHERE id_producto = @id_producto)
        THROW 50011, 'El producto no existe.', 1;

    -- Borrado logico: el producto no se elimina, solo cambia su estado.
    UPDATE catalogo.Producto SET estado = @estado WHERE id_producto = @id_producto;
END;
GO
