/* Permiso que necesita la web: descargar el catalogo en XML/JSON */
USE BD_FerreteriaLUKAT;
GO
GRANT EXECUTE ON catalogo.sp_CatalogoIntercambio TO rol_cajero;
GRANT EXECUTE ON catalogo.sp_CatalogoIntercambio TO rol_almacenero;
GO
