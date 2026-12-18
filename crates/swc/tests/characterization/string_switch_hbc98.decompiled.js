var classify;
(function(_mercury_g, _mercury_apply) {
    var _mercury_make = [];
    _mercury_make[1] = function(_mercury_env) {
        return function classify(_mercury_a1) {
            var _mercury_r0;
            var _mercury_r1;
            var _mercury_r2;
            var _mercury_pc = 0;
            while(true){
                switch(_mercury_pc){
                    case 0:
                        _mercury_r0 = [
                            _mercury_env
                        ];
                        _mercury_r1 = void 0;
                        _mercury_r2 = arguments[0];
                        switch(_mercury_r2){
                            case "alpha":
                                _mercury_pc = 26;
                                break;
                            case "beta":
                                _mercury_pc = 31;
                                break;
                            case "gamma":
                                _mercury_pc = 36;
                                break;
                            case "delta":
                                _mercury_pc = 41;
                                break;
                            case "epsilon":
                                _mercury_pc = 46;
                                break;
                            case "zeta":
                                _mercury_pc = 51;
                                break;
                            case "eta":
                                _mercury_pc = 56;
                                break;
                            case "theta":
                                _mercury_pc = 61;
                                break;
                            case "iota":
                                _mercury_pc = 66;
                                break;
                            case "kappa":
                                _mercury_pc = 71;
                                break;
                            default:
                                _mercury_pc = 76;
                        }
                        continue;
                    case 26:
                        _mercury_r2 = 1;
                        return _mercury_r2;
                    case 31:
                        _mercury_r2 = 2;
                        return _mercury_r2;
                    case 36:
                        _mercury_r2 = 3;
                        return _mercury_r2;
                    case 41:
                        _mercury_r2 = 4;
                        return _mercury_r2;
                    case 46:
                        _mercury_r2 = 5;
                        return _mercury_r2;
                    case 51:
                        _mercury_r2 = 6;
                        return _mercury_r2;
                    case 56:
                        _mercury_r2 = 7;
                        return _mercury_r2;
                    case 61:
                        _mercury_r2 = 8;
                        return _mercury_r2;
                    case 66:
                        _mercury_r2 = 9;
                        return _mercury_r2;
                    case 71:
                        _mercury_r2 = 10;
                        return _mercury_r2;
                    case 76:
                        _mercury_r2 = 1;
                        _mercury_r2 = -_mercury_r2;
                        return _mercury_r2;
                    case 84:
                        _mercury_r2 = void 0;
                        return _mercury_r2;
                }
            }
        };
    };
    return _mercury_apply(function global() {
        var _mercury_r0;
        var _mercury_r1;
        var _mercury_r2;
        var _mercury_r3;
        var _mercury_r4;
        var _mercury_r5;
        var _mercury_r6;
        var _mercury_r7;
        var _mercury_r8;
        var _mercury_r9;
        var _mercury_r10;
        var _mercury_r11;
        var _mercury_r12;
        var _mercury_r13;
        var _mercury_r14;
        var _mercury_pc = 0;
        while(true){
            switch(_mercury_pc){
                case 0:
                    _mercury_r0 = [
                        null
                    ];
                    _mercury_r1 = _mercury_make[1](_mercury_r0);
                    _mercury_r2 = _mercury_g;
                    _mercury_r2["classify"] = _mercury_r1;
                    _mercury_r1 = _mercury_g;
                    if (!("print" in _mercury_r1)) throw new _mercury_g["ReferenceError"]("Property '" + "print" + "' doesn't exist");
                    _mercury_r1 = _mercury_r1["print"];
                    _mercury_r2 = void 0;
                    _mercury_r3 = _mercury_g;
                    if (!("classify" in _mercury_r3)) throw new _mercury_g["ReferenceError"]("Property '" + "classify" + "' doesn't exist");
                    _mercury_r3 = _mercury_r3["classify"];
                    _mercury_r4 = void 0;
                    _mercury_r5 = "beta";
                    _mercury_r3 = _mercury_r3(_mercury_r5);
                    _mercury_r1 = _mercury_r1(_mercury_r3);
                    _mercury_r1 = void 0;
                    return _mercury_r1;
            }
        }
    }, _mercury_g, []);
})(this, this["Reflect"]["apply"]);
