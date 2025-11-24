CREATE OR REPLACE PROCEDURE recertif_consulta_cuenta_contrato_ws_sap (
    p_cuenta_contrato IN VARCHAR2,
    p_respuesta       OUT CLOB
)
IS
    v_response      CLOB;
    l_body_request  VARCHAR2(24000);
    v_buffer        VARCHAR2(32767);
    v_buffer_size   NUMBER := 32000;
    v_offset        NUMBER := 1;
BEGIN
    -- Armar el cuerpo del request con el número de cuenta
    l_body_request := '{"cuentaContrato":"' || p_cuenta_contrato || '", "medidor":""}';

    -- Consumir el servicio REST
    v_response := apex_web_service.make_rest_request(
        p_url           => 'https://servicios.grupovanti.com:443/RESTAdapter/cuentaContrato/consulta/',
        p_http_method   => 'POST',
        p_username      => 'POAPPLRESTEWEB',
        p_password      => 'Ewebvanti2020',
        p_body          => l_body_request,
        p_transfer_timeout => 120
    );

    -- Asignar la respuesta al parámetro OUT
    p_respuesta := v_response;

    -- Mostrar la respuesta en consola (DBMS_OUTPUT)
    v_offset := 1;
    WHILE v_offset <= dbms_lob.getlength(v_response) LOOP
        dbms_lob.read(v_response, v_buffer_size, v_offset, v_buffer);
        DBMS_OUTPUT.PUT_LINE(v_buffer);
        v_offset := v_offset + v_buffer_size;
    END LOOP;

EXCEPTION
    WHEN OTHERS THEN
        DBMS_OUTPUT.PUT_LINE('Error al consumir el servicio: ' || SQLERRM);
        p_respuesta := NULL;
END recertif_consulta_cuenta_contrato_ws_sap;
/