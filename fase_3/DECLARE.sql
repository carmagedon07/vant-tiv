DECLARE
  l_cuenta        VARCHAR2(100);
  l_fecha         DATE;
  l_jornada_desc  VARCHAR2(200);
  l_count         NUMBER;

  l_auth_header   VARCHAR2(32767);
  l_token         VARCHAR2(32767);

  h_secret        VARCHAR2(4000);
  l_key_raw       RAW(32767);
  v_tok           APEX_JWT.T_TOKEN;

  -- Para leer JSON del header/payload
  l_hdr_vals      apex_json.t_values;
  l_pay_vals      apex_json.t_values;
  l_alg           VARCHAR2(20);
  l_exp           NUMBER;           -- exp efectivo (tomado de sub)
  l_nbf           NUMBER;

  -- si quisieras recibir un JSON externo
  l_json          CLOB := :v_json;  -- opcional, si no existe en tu handler puedes quitar esta línea

  /* ---------- Utilidades ---------- */
  PROCEDURE respond(p_status NUMBER, p_reason VARCHAR2, p_json VARCHAR2) IS
  BEGIN
    owa_util.status_line(p_status, p_reason);
    owa_util.mime_header('application/json; charset=utf-8');
    owa_util.http_header_close;
    htp.p(p_json);
  END respond;

  FUNCTION get_auth_header RETURN VARCHAR2 IS
    l_val VARCHAR2(32767);
  BEGIN
    l_val := owa_util.get_cgi_env('HTTP_AUTHORIZATION');
    IF l_val IS NULL THEN
      l_val := owa_util.get_cgi_env('AUTHORIZATION');
    END IF;
    IF l_val IS NULL THEN
      l_val := owa_util.get_cgi_env('HTTP_X_AUTHORIZATION');
    END IF;
    RETURN l_val;
  END;

  FUNCTION get_bearer_token(p_auth IN VARCHAR2) RETURN VARCHAR2 IS
    l_raw    VARCHAR2(32767);
    l_tok    VARCHAR2(32767);
  BEGIN
    IF p_auth IS NULL THEN RETURN NULL; END IF;
    l_raw := TRIM(p_auth);
    IF REGEXP_LIKE(l_raw, '^\s*[Bb][Ee][Aa][Rr][Ee][Rr]') THEN
      l_tok := REGEXP_REPLACE(l_raw, '^\s*[Bb][Ee][Aa][Rr][Ee][Rr]\s*[:=]?\s*', '');
    ELSE
      l_tok := l_raw;
    END IF;
    IF REGEXP_LIKE(l_tok, '^".*"$') THEN
      l_tok := REGEXP_REPLACE(l_tok, '^"(.*)"$', '\1');
    END IF;
    l_tok := TRIM(l_tok);
    IF l_tok IS NULL OR INSTR(l_tok, ' ') > 0 THEN RETURN NULL; END IF;
    IF LENGTH(l_tok) > 4000 THEN RETURN NULL; END IF;
    RETURN l_tok;
  END;

  FUNCTION get_jwt_secret RETURN VARCHAR2 IS
    l_secret VARCHAR2(4000);
  BEGIN
    BEGIN
      EXECUTE IMMEDIATE q'[begin :x := apex_app_setting.get_value(p_name => 'JWT_SECRET'); end;]'
        USING OUT l_secret;
    EXCEPTION WHEN OTHERS THEN
      l_secret := NULL;
    END;
    IF l_secret IS NULL OR TRIM(l_secret) = '' THEN
      l_secret := 'cambia_este_secret_super_secreto';
    END IF;
    RETURN l_secret;
  END;

  FUNCTION epoch_now RETURN NUMBER IS
  BEGIN
    RETURN TRUNC((CAST((SYSTIMESTAMP AT TIME ZONE 'UTC') AS DATE) - DATE '1970-01-01') * 86400);
  END;

  -- Cuenta puntos del JWT (x.y.z => 2)
  FUNCTION count_dots(p_str IN VARCHAR2) RETURN PLS_INTEGER IS
    n PLS_INTEGER := 0; i PLS_INTEGER := 1;
  BEGIN
    WHILE i <= LENGTH(p_str) LOOP
      IF SUBSTR(p_str,i,1)='.' THEN n:=n+1; END IF;
      i := i + 1;
    END LOOP;
    RETURN n;
  END;

  -- Parseo seguro JSON con diagnóstico
  FUNCTION safe_parse_json(p_json IN VARCHAR2,
                           p_where IN VARCHAR2,
                           p_vals  OUT apex_json.t_values) RETURN BOOLEAN IS
  BEGIN
    apex_json.parse(p_vals, p_json);
    RETURN TRUE;
  EXCEPTION
    WHEN OTHERS THEN
      respond(401, 'Unauthorized',
        '{"error":"token_json_invalido""}');
      RETURN FALSE;
  END;

  -- Parsear 'sub' cuando viene como STRING JSON (caso real tuyo)
  FUNCTION extract_exp_from_sub_string(p_vals apex_json.t_values) RETURN NUMBER IS
    l_sub_str  VARCHAR2(32767);
    l_sub_vals apex_json.t_values;
    l_exp_num  NUMBER;
  BEGIN
    -- 'sub' en tu token es un STRING que contiene un JSON con exp, nbf, etc.
    l_sub_str := apex_json.get_varchar2(p_path => 'sub', p_values => p_vals);

    IF l_sub_str IS NULL THEN
      RETURN NULL; -- no hay sub
    END IF;

    -- Si viene con backslashes escapados, APEX_JSON.parse lo tolera;
    -- si no, puedes limpiar con REPLACE(l_sub_str, '\"', '"') si lo ves necesario.
    BEGIN
      apex_json.parse(l_sub_vals, l_sub_str);
      l_exp_num := apex_json.get_number(p_path => 'exp', p_values => l_sub_vals);
      RETURN l_exp_num;
    EXCEPTION
      WHEN OTHERS THEN
        -- No tumbar flujo por esto; reporta token inválido
        respond(401, 'Unauthorized', '{"error":"sub_json_invalido"}');
        RETURN NULL;
    END;
  END;

BEGIN
  /* --------- Parámetros y JWT --------- */
  l_cuenta      := :cuenta_contrato;
  l_auth_header := get_auth_header;
  l_token       := get_bearer_token(l_auth_header);

  IF l_cuenta IS NULL THEN
    respond(400, 'Bad Request', '{"error":"Falta parametro cuenta_contrato"}');
    RETURN;
  END IF;

  IF l_token IS NULL THEN
    respond(401, 'Unauthorized', '{"error":"authorization_header_invalido_o_ausente"}');
    RETURN;
  END IF;

  -- Forma básica (x.y.z) => 2 puntos (acepto 1 o 2 por tolerancia)
  IF count_dots(l_token) NOT IN (1,2) THEN
    respond(401, 'Unauthorized', '{"error":"jwt_formato_invalido"}');
    RETURN;
  END IF;

  /* 1) Decodifica SIN validar para leer header/payload */
  BEGIN
    v_tok := apex_jwt.decode(p_value => l_token);
  EXCEPTION
    WHEN OTHERS THEN
      respond(401, 'Unauthorized', '{"error":"jwt_invalido"}');
      RETURN;
  END;

  /* 2) Lee alg y extrae exp/nbf (en tu caso exp viene dentro de sub como JSON-string) */
  IF NOT safe_parse_json(v_tok.header,  'header',  l_hdr_vals) THEN RETURN; END IF;
  IF NOT safe_parse_json(v_tok.payload, 'payload', l_pay_vals) THEN RETURN; END IF;

  l_alg := apex_json.get_varchar2(p_path => 'alg', p_values => l_hdr_vals);
  -- nbf puede estar en sub también; primero intenta nivel raíz:
  l_nbf := apex_json.get_number(p_path => 'nbf', p_values => l_pay_vals);

  -- exp real desde 'sub' JSON-string
  l_exp := extract_exp_from_sub_string(l_pay_vals);

  /* 3) Si HS256, valida firma; si 'none', sigue sin validar */
  IF l_alg = 'HS256' THEN
    h_secret := get_jwt_secret;
    l_key_raw := utl_i18n.string_to_raw(h_secret, 'AL32UTF8');
    BEGIN
      v_tok := apex_jwt.decode(
                p_value         => l_token,
                p_signature_key => l_key_raw
              );
    EXCEPTION
      WHEN OTHERS THEN
        respond(401, 'Unauthorized', '{"error":"firma_invalida"}');
        RETURN;
    END;
  ELSIF l_alg = 'none' THEN
    NULL; -- solo parsing
  ELSE
    respond(401, 'Unauthorized', '{"error":"algoritmo_no_soportado"}');
    RETURN;
  END IF;

  /* 4) Validaciones de tiempo */
  IF l_exp IS NOT NULL AND epoch_now() > l_exp THEN
    respond(401, 'Unauthorized', '{"error":"token_expirado"}');
    RETURN;
  END IF;

  IF l_nbf IS NOT NULL AND epoch_now() < l_nbf THEN
    respond(401, 'Unauthorized', '{"error":"token_no_vigente"}');
    RETURN;
  END IF;

  /* --------- Consulta principal --------- */
  BEGIN
    SELECT t.fecha, t.descripcion, t.total
      INTO l_fecha, l_jornada_desc, l_count
      FROM (
        SELECT a.FECHA,
               b.DESCRIPCION AS descripcion,
               COUNT(*) OVER() AS total
          FROM AGE_VISITAS a
          JOIN AGE_JORNADAS b ON a.JORNADA_ID = b.ID
         WHERE a.CUENTA_CONTRATO = l_cuenta
           AND a.FECHA > SYSDATE
         ORDER BY a.FECHA DESC
      ) t
     WHERE ROWNUM = 1;
  EXCEPTION
    WHEN NO_DATA_FOUND THEN
      respond(404, 'Not Found', '{"error":"no_visitas_programadas"}');
      RETURN;
  END;

  /* --------- Respuesta OK --------- */
  owa_util.status_line(200, 'OK');
  owa_util.mime_header('application/json; charset=utf-8');
  owa_util.http_header_close;

  htp.p('{');
  htp.p('  "ultima_visita": "' || TO_CHAR(l_fecha, 'DD/MM/YYYY HH24:MI') || '",');
  htp.p('  "jornada": "' || REPLACE(l_jornada_desc, '"','\"') || '"');
  htp.p('}');

EXCEPTION
  WHEN OTHERS THEN
    respond(500, 'Internal Server Error',
            '{"error":"internal_error","message":"' ||
            REPLACE(SUBSTR(SQLERRM,1,300),'"','\"') || '"}');
END;
